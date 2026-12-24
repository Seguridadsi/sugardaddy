// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La rotación de emergencia de las claves del panel (docs/administrador/claves/compromiso.md,
 * modelo de amenazas del 2026-11-14 §6).
 *
 * Las claves del panel en las que confía un nodo ya rotan con una versión firmada (panel.ts) o
 * con la orden `panel` (ordenes.ts). Las dos firman con claves de trabajo que viven en Azure, y
 * la versión la reparte el propio panel: con el panel tomado, el tenant comprometido o una clave
 * de trabajo filtrada, ninguno de los dos caminos basta. Esta orden los cubre:
 *
 * - La firma la RAÍZ fuera de línea (las dos YubiKey, raiz.ts), con su umbral. Ni la clave del
 *   panel ni ninguna de publicación sirven: lo que hay en Azure no puede dar esta orden.
 * - El nodo la busca en el repo público cada media hora, le conteste el panel o no: un panel
 *   tomado que sigue latiendo no la puede esconder.
 * - Cambia la lista de claves del panel (y, si trae `direccion`, la dirección) de los nodos que
 *   estén en uno de los paneles de `antes` y confíen en alguna de las claves de la lista o de
 *   las que sustituye (`reemplaza`, como clavesPanelTras). Un nodo de la central de un MSP no la
 *   sigue.
 * - Caduca (90 días como mucho) y una más vieja o igual que la aplicada no vale.
 *
 * Solo la siguen los nodos con raíz (PUBLICACION_RAIZ). Sin ella no hay nada fuera de línea con
 * que comprobarla.
 */
import { direccionReleValida } from './index.ts';
import { direccionPanelValida, nombrePanel, MAX_VIDA_ORDEN_PANEL } from './ordenes.ts';
import { motivoClavesPanel, type ClavesPanel } from './panel.ts';
import { cuantasFirman } from './raiz.ts';
import { huellaDe, type Firma, type Firmante, type RaizDeConfianza } from './confianza.ts';

export type OrdenEmergenciaPanel = {
	tipo: 'emergencia-panel';
	version: 1;
	/* Los nombres DNS de los paneles cuyos nodos la siguen. */
	antes: string[];
	clavesPanel: ClavesPanel;
	/* Otra dirección del panel (tenant perdido); sin ella, la misma. */
	direccion?: string;
	caduca: string;
	emitida: string;
};

export type EmergenciaPanelFirmada = { orden: string; firmas: Firma[] };

const fecha = (x: unknown) => typeof x === 'string' && Number.isFinite(Date.parse(x));

export function motivoOrdenEmergenciaPanel(x: unknown): string | null {
	const o = x as OrdenEmergenciaPanel;
	if (!o || typeof o !== 'object' || o.tipo !== 'emergencia-panel' || o.version !== 1)
		return 'not a Central emergency order';
	if (
		!Array.isArray(o.antes) ||
		o.antes.length === 0 ||
		o.antes.length > 8 ||
		!o.antes.every(direccionReleValida)
	)
		return 'malformed Central names';
	const m = motivoClavesPanel(o.clavesPanel);
	if (m) return m;
	if (o.direccion !== undefined && !direccionPanelValida(o.direccion))
		return 'malformed Central address';
	if (!fecha(o.emitida) || !fecha(o.caduca) || Date.parse(o.caduca) <= Date.parse(o.emitida))
		return 'malformed validity dates';
	if (Date.parse(o.caduca) - Date.parse(o.emitida) > MAX_VIDA_ORDEN_PANEL)
		return 'a Central emergency order cannot last more than 90 days';
	return null;
}

/* Firma (umbral de la raíz en la que se confía) y forma. La ventana la mira quien la aplica. */
export function verificarEmergenciaPanel(
	raiz: RaizDeConfianza | undefined,
	f: unknown
): { ok: true; orden: OrdenEmergenciaPanel } | { ok: false; motivo: string } {
	if (!raiz) return { ok: false, motivo: 'this node has no signing root to check the order' };
	const x = f as EmergenciaPanelFirmada;
	if (
		!x ||
		typeof x !== 'object' ||
		typeof x.orden !== 'string' ||
		x.orden.length > 8192 ||
		!Array.isArray(x.firmas) ||
		x.firmas.length === 0 ||
		x.firmas.length > 16
	)
		return { ok: false, motivo: 'does not have the form of a signed emergency order' };
	if (cuantasFirman(raiz.claves, x.orden, x.firmas) < raiz.umbral)
		return { ok: false, motivo: 'the order is not signed by the SeguridadSI signing root' };
	let o: unknown;
	try {
		o = JSON.parse(x.orden);
	} catch {
		return { ok: false, motivo: 'the signed content is not JSON' };
	}
	const m = motivoOrdenEmergenciaPanel(o);
	return m ? { ok: false, motivo: m } : { ok: true, orden: o as OrdenEmergenciaPanel };
}

/* Si es para un nodo en `panelActual`, ahora: qué falla, o null. */
export function motivoEmergenciaPanelAqui(
	o: OrdenEmergenciaPanel,
	panelActual: string,
	ahora = Date.now()
): string | null {
	if (ahora > Date.parse(o.caduca)) return 'the Central emergency order has expired';
	const actual = nombrePanel(panelActual);
	if (!actual || !o.antes.includes(actual))
		return 'the Central emergency order is not for the Central this node uses';
	return null;
}

/* La firman las llaves raíz que se presenten (herramientas/raiz.ts emergencia). */
export function firmarEmergenciaPanel(
	o: OrdenEmergenciaPanel,
	firmantes: readonly Firmante[]
): EmergenciaPanelFirmada {
	const m = motivoOrdenEmergenciaPanel(o);
	if (m) throw new Error(m);
	const texto = JSON.stringify(o);
	return {
		orden: texto,
		firmas: firmantes.map((k) => ({ clave: huellaDe(k.publica), firma: k.firmar(texto) }))
	};
}

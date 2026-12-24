// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El aviso de baja (D3-A del plan del CRA, docs/negocio/legal/cra/plan.md): lo que contesta el
 * panel al latido de un nodo cuyo cliente está dado de baja. Firmado con la clave del panel,
 * como el estado deseado, para que no se confunda con un 401 (que también da un nodo
 * desconocido, una firma mala o un panel con la base mal puesta) ni con un panel caído: nada de
 * eso cambia nada en el nodo.
 *
 * Con el aviso, la consola enseña el banner y lleva la cuenta; pasados 30 días de baja seguida
 * (la baja se puede deshacer, F34), el actualizador lo comprueba él mismo con las claves del
 * panel que fijó y pasa el nodo, una sola vez y sin vuelta, de Cloud a Community: sigue
 * recibiendo los arreglos de seguridad gratis (art. 13.8 del CRA).
 *
 * `tipo` impide que esta firma pase por la de un estado deseado o una lista, o al revés.
 *
 * Gemelo en Go: sensor/internal/actualizador/baja.go.
 */
import { motivoFirmas, type Firma } from './confianza.ts';
import { firmadoPorPanel } from './panel.ts';

export const TIPO_AVISO_BAJA = 'baja';

export type AvisoBaja = {
	tipo: typeof TIPO_AVISO_BAJA;
	version: 1;
	nodo: string;
	cliente: string;
	/* Cuándo se dio de baja al cliente (clientes.baja). Deshacerla y volver a darla la cambia. */
	baja: string;
	/* Cuándo lo firmó el panel. */
	emitido: string;
};

export type AvisoBajaFirmado = { aviso: string; firma: string; firmas?: Firma[] };

const DIA_MS = 86_400_000;

/* Cuánto tiene que durar la baja antes de pasar a Community. */
export const PLAZO_BAJA_MS = 30 * DIA_MS;

/*
 * Cuánto vale un aviso desde que se firmó (y cuánto puede ir por delante del reloj del nodo). El
 * panel reutiliza una firma hasta media hora y el nodo late cada minuto: dos horas dejan margen
 * a un latido perdido sin dejar que un aviso viejo valga para otra cosa.
 */
export const VIGENCIA_AVISO_BAJA_MS = 2 * 3600_000;

const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const fecha = (x: unknown) =>
	typeof x === 'string' && RFC3339.test(x) && Number.isFinite(Date.parse(x));

/* El texto que se firma. */
export const textoAvisoBaja = (a: AvisoBaja) => JSON.stringify(a);

/* Qué falla en la forma de un aviso ya leído, o null. */
export function motivoAvisoBaja(x: unknown): string | null {
	const a = x as AvisoBaja;
	if (!a || typeof a !== 'object' || a.tipo !== TIPO_AVISO_BAJA) return 'not an offboarding notice';
	if (a.version !== 1) return 'unknown offboarding notice version';
	if (typeof a.nodo !== 'string' || !ID.test(a.nodo)) return 'malformed node';
	if (typeof a.cliente !== 'string' || !ID.test(a.cliente)) return 'malformed customer';
	if (!fecha(a.baja) || !fecha(a.emitido)) return 'malformed dates';
	if (Date.parse(a.baja) > Date.parse(a.emitido))
		return 'the offboarding date is after the issue date';
	return null;
}

/*
 * Firma, forma, que sea para este nodo y este cliente, y que esté vigente. claves: las del panel
 * en las que confía el nodo (clavesDelPanel). Un aviso más viejo que el último estado aceptado
 * (`ultimoEmitido`) no vale: repetirlo no deshace lo que el panel ya ha dicho después.
 */
export function verificarAvisoBaja(
	claves: string | readonly string[],
	f: unknown,
	esperado: { nodo: string; cliente: string },
	ahora = Date.now(),
	opciones: { ultimoEmitido?: string | null } = {}
): { ok: true; aviso: AvisoBaja } | { ok: false; motivo: string } {
	const x = f as AvisoBajaFirmado;
	if (!x || typeof x !== 'object' || typeof x.aviso !== 'string' || motivoFirmas(x.firmas))
		return { ok: false, motivo: 'invalid Central signature' };
	if (!firmadoPorPanel(claves, x.aviso, x.firma, x.firmas))
		return { ok: false, motivo: 'invalid Central signature' };
	let a: AvisoBaja;
	try {
		a = JSON.parse(x.aviso) as AvisoBaja;
	} catch {
		return { ok: false, motivo: 'not an offboarding notice' };
	}
	const m = motivoAvisoBaja(a);
	if (m) return { ok: false, motivo: m };
	if (a.nodo !== esperado.nodo) return { ok: false, motivo: 'the notice is for another node' };
	if (a.cliente !== esperado.cliente)
		return { ok: false, motivo: 'the notice is for another customer' };
	const emitido = Date.parse(a.emitido);
	if (emitido > ahora + VIGENCIA_AVISO_BAJA_MS)
		return { ok: false, motivo: 'the notice has an invalid issue date' };
	if (emitido < ahora - VIGENCIA_AVISO_BAJA_MS)
		return { ok: false, motivo: 'the notice has expired' };
	const ultimo = opciones.ultimoEmitido ? Date.parse(opciones.ultimoEmitido) : NaN;
	if (Number.isFinite(ultimo) && emitido < ultimo)
		return { ok: false, motivo: 'the notice is older than the last state accepted' };
	return { ok: true, aviso: a };
}

/* Si la baja que dice el aviso dura ya el plazo, según lo firmado (no el reloj del nodo). */
export const bajaCumplida = (a: AvisoBaja) =>
	Date.parse(a.emitido) - Date.parse(a.baja) >= PLAZO_BAJA_MS;

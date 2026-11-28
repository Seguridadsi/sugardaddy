import { env } from '$env/dynamic/private';
import { estadoCanal } from './canal';
import { esCommunity } from './edicion';

/*
 * La plantilla de Azure Lighthouse con la que el cliente delega el grupo de recursos de su
 * Sentinel a quien le presta el SOC (la central lo sirve en /api/lighthouse/azuredeploy.json,
 * apps/central/src/lib/server/lighthouse.ts). Es la de la central que gestiona este nodo,
 * que puede ser la de un MSP; si aún no está dado de alta, la de SUGARDADDY_PANEL_URL.
 * Solo en la edición de pago: en Community no hay SOC que contratar. Y solo si esa central la
 * sirve de verdad (quien la opera ha configurado su grupo del SOC): si no, un botón que acaba en
 * un error del portal. Lo que contesta se recuerda una hora.
 */
const PANEL = env.SUGARDADDY_PANEL_URL ?? 'https://sugardaddy-central.azurewebsites.net';

const HORA_MS = 3600_000;
const ofrecida = new Map<string, { si: boolean; hasta: number }>();

async function laSirve(plantilla: string): Promise<boolean> {
	const visto = ofrecida.get(plantilla);
	if (visto && visto.hasta > Date.now()) return visto.si;
	let si = false;
	try {
		const r = await fetch(plantilla, { signal: AbortSignal.timeout(5000) });
		si = r.ok;
		await r.body?.cancel();
	} catch {
		/* Sin respuesta: no se ofrece; se vuelve a mirar en una hora. */
	}
	ofrecida.set(plantilla, { si, hasta: Date.now() + HORA_MS });
	return si;
}

export async function lighthouse(): Promise<{ plantilla: string; portal: string } | null> {
	if (esCommunity()) return null;
	const base = ((await estadoCanal())?.panel || PANEL).replace(/\/+$/, '');
	const plantilla = `${base}/api/lighthouse/azuredeploy.json`;
	if (!(await laSirve(plantilla))) return null;
	return {
		plantilla,
		portal: `https://portal.azure.com/#create/Microsoft.Template/uri/${encodeURIComponent(plantilla)}`
	};
}

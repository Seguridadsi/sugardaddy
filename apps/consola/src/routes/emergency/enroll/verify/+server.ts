import { leerJson, LIMITES_PEQUENOS } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { registrar } from '#lib/server/emergencia.ts';

export const POST = async ({ url, cookies, request }) => {
	const cuerpo = await leerJson(request, LIMITES_PEQUENOS);
	if (!cuerpo || typeof cuerpo !== 'object' || typeof cuerpo.id !== 'string')
		error(400, 'Malformed request');
	const r = await registrar(cookies.get('sd_reto'), cuerpo, url.origin, url.hostname);
	cookies.delete('sd_reto', { path: '/emergency' });
	if (!r.ok) error(400, r.motivo);
	return json({ ok: true });
};

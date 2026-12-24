// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson, LIMITES_PEQUENOS } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { COOKIE_RETO, registrar } from '#lib/server/emergencia.ts';
import { origenDePeticion, rpIdDe } from '#lib/server/origen-peticion.ts';

export const POST = async ({ url, cookies, request }) => {
	const cuerpo = await leerJson(request, LIMITES_PEQUENOS);
	if (!cuerpo || typeof cuerpo !== 'object' || typeof cuerpo.id !== 'string')
		error(400, 'Malformed request');
	const origen = await origenDePeticion({ url, request });
	const r = await registrar(cookies.get(COOKIE_RETO), cuerpo, origen, rpIdDe(origen));
	cookies.delete(COOKIE_RETO, { path: '/', secure: true });
	if (!r.ok) error(400, r.motivo);
	return json({ ok: true });
};

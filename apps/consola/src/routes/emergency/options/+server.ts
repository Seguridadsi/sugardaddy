// SPDX-License-Identifier: AGPL-3.0-only
import { error, json } from '@sveltejs/kit';
import { sinLlavePorIp } from '#lib/llave-por-ip.ts';
import { COOKIE_RETO, opcionesEntrada } from '#lib/server/emergencia.ts';
import { origenDePeticion, rpIdDe } from '#lib/server/origen-peticion.ts';

export const POST = async ({ url, request, cookies }) => {
	const rpID = rpIdDe(await origenDePeticion({ url, request }));
	const porIp = sinLlavePorIp(rpID);
	if (porIp) error(400, porIp);
	const r = await opcionesEntrada(rpID);
	if (!r) error(404, 'This node has no emergency key registered');
	cookies.set(COOKIE_RETO, r.reto, {
		path: '/',
		httpOnly: true,
		sameSite: 'strict',
		secure: true,
		maxAge: 300
	});
	return json(r.opciones);
};

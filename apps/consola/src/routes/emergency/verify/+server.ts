// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson, LIMITES_PEQUENOS } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { abrir } from '#lib/server/auth/sesion.ts';
import { auditar } from '#lib/server/consultas.ts';
import { COOKIE_RETO, verificarEntrada } from '#lib/server/emergencia.ts';
import { origenDePeticion, rpIdDe } from '#lib/server/origen-peticion.ts';

/* Entrar con la llave: rol de administrador, y que se sepa. */
export const POST = async ({ url, cookies, request }) => {
	const cuerpo = await leerJson(request, LIMITES_PEQUENOS);
	if (!cuerpo || typeof cuerpo !== 'object' || typeof cuerpo.id !== 'string')
		error(400, 'Malformed request');
	const origen = await origenDePeticion({ url, request });
	const llave = await verificarEntrada(cookies.get(COOKIE_RETO), cuerpo, origen, rpIdDe(origen));
	cookies.delete(COOKIE_RETO, { path: '/', secure: true });
	if (!llave) {
		await auditar('anonymous', 'emergency sign-in failed');
		error(401, 'The key is not valid for this node');
	}
	const quien = `emergency · ${llave.nombre}`;
	await abrir(cookies, {
		oid: `emergencia:${llave.id}`,
		correo: quien,
		nombre: quien,
		roles: ['admin'],
		soporte: false
	});
	await auditar(quien, 'EMERGENCY SIGN-IN', { llave: llave.nombre });
	return json({ ok: true });
};

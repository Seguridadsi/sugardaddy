// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson, LIMITES_PEQUENOS } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { sinLlavePorIp } from '#lib/llave-por-ip.ts';
import { claveCorrecta, pendientesAlEntrar } from '#lib/server/auth/local.ts';
import { opcionesAltaPasskey } from '#lib/server/auth/segundo-factor.ts';
import { origenDePeticion, rpIdDe } from '#lib/server/origen-peticion.ts';
import { guardarRetoCuenta, COOKIE_RETO_CUENTA, idLocalDe } from '#lib/server/auth/reto-cuenta.ts';

/* Añadir una passkey desde Mi cuenta: las opciones de registro. */
export const POST = async ({ url, cookies, locals, request }) => {
	const id = idLocalDe(locals);
	if (!id) error(403, 'Only users with local sign-in can add a passkey.');
	const rpID = rpIdDe(await origenDePeticion({ url, request }));
	const porIp = sinLlavePorIp(rpID);
	if (porIp) error(400, porIp);
	/* Con solo una sesión robada no se añade una passkey: antes del reto, la contraseña (C37). */
	const cuerpo = (await leerJson(request, LIMITES_PEQUENOS)) as { clave?: unknown } | null;
	if (!(await claveCorrecta(id, typeof cuerpo?.clave === 'string' ? cuerpo.clave : '')))
		error(400, 'Enter your current password to add a passkey.');
	const usuario = (await pendientesAlEntrar(id))?.usuario ?? 'user';
	const o = await opcionesAltaPasskey(rpID, id, usuario);
	cookies.set(COOKIE_RETO_CUENTA, guardarRetoCuenta({ reto: o.challenge, id }), {
		path: '/account',
		httpOnly: true,
		sameSite: 'strict',
		secure: true,
		maxAge: 300
	});
	return json(o);
};

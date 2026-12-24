// SPDX-License-Identifier: AGPL-3.0-only
import { error, json } from '@sveltejs/kit';
import { sinLlavePorIp } from '#lib/llave-por-ip.ts';
import { leerPaso, opcionesPasoPasskey } from '#lib/server/auth/segundo-factor.ts';
import { origenDePeticion, rpIdDe } from '#lib/server/origen-peticion.ts';

/* Las opciones de WebAuthn del paso en curso: entrar con una passkey o darla de alta. */
export const POST = async ({ url, request, cookies }) => {
	const p = await leerPaso(cookies);
	if (!p) error(401, 'Sign-in has expired. Sign in again.');
	const rpID = rpIdDe(await origenDePeticion({ url, request }));
	const porIp = sinLlavePorIp(rpID);
	if (porIp) error(400, porIp);
	const o = await opcionesPasoPasskey(p, rpID);
	if (!o) error(404, 'You have no passkey registered.');
	return json(o);
};

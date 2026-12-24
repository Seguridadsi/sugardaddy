// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson, LIMITES_PEQUENOS } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import {
	altaEnPasoPasskey,
	cerrarPaso,
	despuesDelFactor,
	leerPaso,
	verificarPasskey
} from '#lib/server/auth/segundo-factor.ts';
import { origenDePeticion, rpIdDe } from '#lib/server/origen-peticion.ts';

/*
 * La respuesta del navegador. Al entrar, si vale, sigue la entrada y dice adónde
 * ir; en el alta, guarda la passkey y devuelve los códigos de recuperación.
 */
export const POST = async ({ url, cookies, request }) => {
	const p = await leerPaso(cookies);
	if (!p) error(401, 'Sign-in has expired. Sign in again.');
	const cuerpo = (await leerJson(request, LIMITES_PEQUENOS)) as {
		respuesta?: unknown;
		nombre?: unknown;
	} | null;
	if (!cuerpo?.respuesta) error(400, 'Missing passkey response.');
	const origen = await origenDePeticion({ url, request });
	if (p.modo === 'alta') {
		const r = await altaEnPasoPasskey(
			p,
			cuerpo.respuesta as never,
			origen,
			rpIdDe(origen),
			typeof cuerpo.nombre === 'string' ? cuerpo.nombre : ''
		);
		if (!r.ok) error(400, r.error);
		return json({ codigos: r.codigos });
	}
	const r = await verificarPasskey(cookies, p, cuerpo.respuesta as never, origen, rpIdDe(origen));
	if (!r.ok) error(r.fin ? 401 : 400, r.error);
	cerrarPaso(cookies);
	return json({
		ir: await despuesDelFactor(cookies, p.id, p.identidad, p.volverA, r.factor)
	});
};

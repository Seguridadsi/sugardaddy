// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson, LIMITES_PEQUENOS } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { sinLlavePorIp } from '#lib/llave-por-ip.ts';
import { puede } from '#lib/permisos.ts';
import { COOKIE_RETO, codigoValido, opcionesRegistro } from '#lib/server/emergencia.ts';
import { origenDePeticion, rpIdDe } from '#lib/server/origen-peticion.ts';

/* Registrar una llave: un administrador con su sesión, o quien tenga un código sacado en la máquina. */
export const POST = async ({ url, cookies, request, locals }) => {
	const rpID = rpIdDe(await origenDePeticion({ url, request }));
	const porIp = sinLlavePorIp(rpID);
	if (porIp) error(400, porIp);
	const b = (await leerJson(request, LIMITES_PEQUENOS)) ?? {};
	const nombre = String(b?.nombre ?? '')
		.trim()
		.slice(0, 60);
	if (nombre.length < 3) error(400, 'Give the key a name (e.g. "Safe YubiKey")');
	const admin = !!locals.usuario && puede(locals.usuario.roles, 'ajustes');
	const conCodigo = !admin && (await codigoValido(b?.codigo ?? null));
	if (!admin && !conCodigo)
		error(403, 'You must be an administrator or have a valid enrollment code');
	const quien = admin ? locals.usuario!.correo : 'emergency code';
	const r = await opcionesRegistro(rpID, nombre, quien, conCodigo ? b.codigo : null);
	cookies.set(COOKIE_RETO, r.reto, {
		path: '/',
		httpOnly: true,
		sameSite: 'strict',
		secure: true,
		maxAge: 300
	});
	return json(r.opciones);
};

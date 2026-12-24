// SPDX-License-Identifier: AGPL-3.0-only
import { redirect } from '@sveltejs/kit';
import { urlDeCierre } from '@sugardaddy/entra';
import { configActiva } from '#lib/server/auth/entra-propio.ts';
import { cerrar } from '#lib/server/auth/sesion.ts';
import { auditar } from '#lib/server/consultas.ts';
import { alSalirSoporte } from '#lib/server/soporte.ts';
import { origenDePeticion } from '#lib/server/origen-peticion.ts';

/* Solo POST: que un enlace ajeno no pueda cerrarle la sesión a nadie. */
export const POST = async ({ url, request, cookies, locals }) => {
	if (locals.usuario) await auditar(locals.usuario.correo, 'sign-out');
	const oid = await cerrar(cookies);
	/* Soporte justo a tiempo: al salir la persona de soporte, el acceso se cierra con ella. */
	if (locals.usuario?.soporte) await alSalirSoporte(locals.usuario.correo);
	/*
	 * Solo una sesión federada (de Entra) se cierra también en Microsoft, para que
	 * el siguiente en este ordenador no entre de un clic. Las locales y las de
	 * emergencia no pasan por Microsoft: mandarlas allí sería un desvío sin sentido.
	 */
	/*
	 * Con OIDC no se redirige al proveedor: la CSP (form-action) solo deja seguir
	 * hasta Microsoft. La entrada enseña el enlace para salir también allí.
	 */
	if (oid?.startsWith('oidc:')) redirect(303, '/sign-in?salida=oidc');
	const federada = !!oid && !oid.startsWith('local:') && !oid.startsWith('emergencia:');
	const activa = federada ? await configActiva() : null;
	/* El cierre de Entra sale fuera: Kit 3 pide decirlo. */
	const vuelta = activa
		? urlDeCierre(activa.config, `${await origenDePeticion({ url, request })}/auth/callback`)
		: '/sign-in';
	redirect(303, vuelta, { external: true });
};

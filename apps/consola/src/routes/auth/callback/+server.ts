// SPDX-License-Identifier: AGPL-3.0-only
import { timingSafeEqual } from 'node:crypto';
import { redirect } from '@sveltejs/kit';
import { canjear, volverSeguro } from '@sugardaddy/entra';
import { puede } from '#lib/permisos.ts';
import { COOKIE_OIDC, identidadPropia, type PuertaInvitado } from '#lib/server/auth/entra.ts';
import {
	activarEntraPropio,
	activarExigenciaMfa,
	canjearCodigo,
	configActiva,
	configPropia
} from '#lib/server/auth/entra-propio.ts';
import { soporte } from '#lib/server/soporte.ts';
import { abrir } from '#lib/server/auth/sesion.ts';
import { auditar } from '#lib/server/consultas.ts';
import { operador } from '#lib/server/operador.ts';
import { origenDePeticion } from '#lib/server/origen-peticion.ts';

export const GET = async ({ url, cookies, request, locals }) => {
	const guardado = cookies.get(COOKIE_OIDC);
	cookies.delete(COOKIE_OIDC, { path: '/', secure: true });
	if (!guardado) {
		if (!url.search) redirect(303, '/sign-in?salida=1');
		await auditar('anonymous', 'sign-in denied', {
			motivo: 'no outbound cookie',
			agente: request.headers.get('user-agent')?.slice(0, 120)
		});
		redirect(303, '/sign-in?error=caducado');
	}
	const { estado, nonce, verificador, volverA, probar, activarMfa, contexto } =
		JSON.parse(guardado);
	/* Una prueba desde Ajustes vuelve a Ajustes, con el motivo si sale mal. */
	function fuera(motivo: string): never {
		redirect(303, probar ? `/settings?entra=${motivo}#entra` : `/sign-in?error=${motivo}`);
	}

	const errorOidc = url.searchParams.get('error');
	if (errorOidc) {
		const motivo = /^[a-zA-Z0-9_.-]{1,80}$/.test(errorOidc) ? errorOidc : 'oidc_error';
		await auditar('anonymous', 'sign-in denied', { motivo });
		fuera('rechazado');
	}
	/* En tiempo constante (auditoría 2026-11-24, AUTH-04). */
	const llegado = Buffer.from(url.searchParams.get('state') ?? '');
	const esperado = Buffer.from(typeof estado === 'string' ? estado : '');
	if (
		!esperado.length ||
		llegado.length !== esperado.length ||
		!timingSafeEqual(llegado, esperado)
	) {
		await auditar('anonymous', 'sign-in denied', { motivo: 'estado' });
		fuera('estado');
	}
	const codigo = url.searchParams.get('code');
	if (!codigo) fuera('caducado');
	/* La misma que en la ida (auth/login): la del nombre por el que se ha vuelto. */
	const redirectUri = `${await origenDePeticion({ url, request })}/auth/callback`;

	/*
	 * La prueba del Entra propio: la hace un administrador que ya está dentro, y
	 * solo se activa si Microsoft devuelve a alguien con el rol admin. Su sesión
	 * no cambia.
	 */
	if (probar) {
		if (!locals.usuario || !puede(locals.usuario.roles, 'ajustes')) redirect(303, '/sign-in');
		const config = await configPropia();
		if (!config) fuera('sin-config');
		let p;
		try {
			p = await canjear(config, { codigo, redirectUri, verificador, nonce });
		} catch (e) {
			console.error('[auth] test exchange failed', e);
			fuera('canje');
		}
		/*
		 * La prueba también exige la MFA configurada: así se ve antes de activarlo si
		 * llega. Para activar la exigencia de una heredada, la exige con el contexto pedido.
		 */
		const mfa = activarMfa ? { exigirMfa: true, contextoAuth: contexto ?? null } : config;
		const r = identidadPropia(p, null, mfa);
		if ('rechazo' in r) fuera(r.rechazo);
		else if (!r.roles.includes('admin')) fuera('sin-admin');
		else if (activarMfa) {
			await activarExigenciaMfa(locals.usuario.correo, r.correo, contexto ?? null);
			redirect(303, '/settings?entra=mfa-activada#entra');
		} else {
			await activarEntraPropio(locals.usuario.correo, r.correo);
			redirect(303, '/settings?entra=activado#entra');
		}
	}

	const activa = await configActiva();
	if (!activa) redirect(303, '/sign-in');

	/*
	 * La puerta de soporte solo existe mientras el cliente la tenga abierta: es la
	 * persona que la pidió, invitada en su tenant.
	 */
	const sop = await soporte();
	const abierta = sop.estado === 'abierto' && sop.rol ? sop.rol : null;
	const invitado: PuertaInvitado =
		abierta && sop.solicitud
			? { correo: sop.solicitud.por, tenant: sop.solicitud.tenant ?? null, rol: abierta }
			: null;

	let r;
	try {
		r = await canjearCodigo(activa, { codigo, redirectUri, verificador, nonce }, invitado);
	} catch (e) {
		console.error('[auth] exchange failed', e);
		await auditar('anonymous', 'sign-in denied', { motivo: 'canje' });
		redirect(303, '/sign-in?error=canje');
	}
	if ('rechazo' in r) {
		await auditar('anonymous', 'sign-in denied', { motivo: r.rechazo });
		redirect(303, `/sign-in?error=${r.rechazo}`);
	}

	/* Con el Entra propio y la MFA comprobada en el token, la sesión lo apunta. */
	await abrir(cookies, r, activa.modo === 'propio' && activa.config.exigirMfa ? 'idp' : null);
	await auditar(r.correo, r.soporte ? `support sign-in by ${await operador()}` : 'sign-in', {
		roles: r.roles
	});
	redirect(303, volverSeguro(volverA));
};

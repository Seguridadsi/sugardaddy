// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Quién entra en este nodo con una identidad federada. El flujo con Microsoft
 * está en @sugardaddy/entra; aquí solo se decide, con el token ya verificado.
 *
 * Con el Entra propio del cliente (su tenant, configurado desde Ajustes,
 * entra-propio.ts): el tenant ya es solo suyo, la aplicación exige asignación y
 * basta con traer un rol. El soporte de SeguridadSI entra como invitado en ese
 * tenant, con el rol `soporte` (identidadPropia; docs/diseno/identidad-clientes.md §2).
 */
import type { JWTPayload } from 'jose';
import { correoDe, huboMfaEntra } from '@sugardaddy/entra';
import { ROLES, type Rol } from './permisos';

/*
 * `__Host-`: lleva el state, el nonce y el verificador PKCE sin firmar; otro nombre de la
 * misma zona (otro `*.nodos.seguridadsi.com`) no debe poder fijarla con Domain.
 */
export const COOKIE_OIDC = '__Host-sd_oidc';

export type Identidad = {
	oid: string;
	correo: string;
	nombre: string;
	roles: Rol[];
	soporte: boolean;
};

export type Rechazo = {
	rechazo: 'sin_rol' | 'sin_correo' | 'sin_oid' | 'soporte_cerrado' | 'soporte_otro' | 'sin_mfa';
};

/*
 * MFA en el Entra propio (auditoría 2026-11-14): de serie se exige que el token
 * diga que la hubo (`amr`, o `acrs` con el contexto de autenticación pedido).
 * Solo se apaga con una decisión explícita y auditada en Ajustes.
 */
export type ExigenciaMfa = { exigirMfa: boolean; contextoAuth?: string | null };
const MFA_DE_SERIE: ExigenciaMfa = { exigirMfa: true };

/* El rol de aplicación que el cliente asigna a la persona de soporte invitada en su tenant. */
export const ROL_SOPORTE = 'soporte';

const rolesDe = (p: JWTPayload) =>
	(Array.isArray(p.roles) ? p.roles : []).filter((r): r is Rol =>
		(ROLES as readonly unknown[]).includes(r)
	);

/*
 * El soporte abierto, visto desde el Entra propio: quién lo pidió (firmado por
 * el panel), de qué tenant es SeguridadSI (también firmado) y el rol que eligió
 * el cliente. Nulo si el soporte no está abierto.
 */
export type PuertaInvitado = { correo: string; tenant: string | null; rol: Rol } | null;

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/* El claim `idp` de un invitado dice qué tenant le autenticó; tiene dos formas. */
export function idpEsTenant(idp: unknown, tenant: string | null) {
	if (typeof idp !== 'string' || !tenant || !GUID.test(tenant)) return false;
	const t = tenant.toLowerCase();
	const i = idp.toLowerCase().replace(/\/+$/, '');
	return (
		i === `https://sts.windows.net/${t}` || i === `https://login.microsoftonline.com/${t}/v2.0`
	);
}

/*
 * Con el Entra propio del cliente: quien llega ya es de su tenant (lo garantiza
 * el emisor del token) y la aplicación solo deja pasar a quien tiene asignado
 * un rol.
 *
 * Con el rol `soporte`, solo entra la persona de SeguridadSI que pidió el acceso,
 * como invitada (acct = 1), autenticada en el tenant de SeguridadSI (idp) y con
 * el soporte abierto; y entra con el rol que eligió el cliente, no con el del token.
 *
 * Y todos, también el soporte, con MFA en el token salvo que se haya apagado.
 */
export function identidadPropia(
	p: JWTPayload,
	puerta: PuertaInvitado = null,
	mfa: ExigenciaMfa = MFA_DE_SERIE
): Identidad | Rechazo {
	if (typeof p.oid !== 'string') return { rechazo: 'sin_oid' };
	if (mfa.exigirMfa && !huboMfaEntra(p, mfa.contextoAuth)) return { rechazo: 'sin_mfa' };
	const correo = correoDe(p);
	const nombre = typeof p.name === 'string' ? p.name : (correo ?? '');
	if (Array.isArray(p.roles) && p.roles.includes(ROL_SOPORTE)) {
		if (!puerta) return { rechazo: 'soporte_cerrado' };
		if (!correo) return { rechazo: 'sin_correo' };
		const invitado = p.acct === 1 || p.acct === '1';
		if (!invitado || correo !== puerta.correo.toLowerCase() || !idpEsTenant(p.idp, puerta.tenant))
			return { rechazo: 'soporte_otro' };
		return { oid: p.oid, correo, nombre, roles: [puerta.rol], soporte: true };
	}
	const roles = rolesDe(p);
	if (roles.length === 0) return { rechazo: 'sin_rol' };
	if (!correo) return { rechazo: 'sin_correo' };
	return { oid: p.oid, correo, nombre, roles, soporte: false };
}

// SPDX-License-Identifier: AGPL-3.0-only
import { fail, redirect } from '@sveltejs/kit';
import { env } from '#lib/server/entorno.ts';
import { exigir } from '#lib/server/auth/permisos.ts';
import {
	aprobarCambio,
	huellaDe,
	leerCaNodo,
	nombreDe,
	raizActiva,
	sensoresSinRaizNueva
} from '#lib/server/ca-nodo.ts';
import { nombreConsola } from '#lib/server/direccion-consola.ts';
import { normalizarIp } from '#lib/server/pruebas.ts';
import {
	activar,
	desactivar,
	ipSugerida,
	leerNombrePublico,
	viaDelNodo,
	ZONA_POR_DEFECTO,
	zonaDe
} from '#lib/server/nombre-publico.ts';
import { puedeRegistrarse } from '#lib/server/registro.ts';
import { configActiva } from '#lib/server/auth/entra-propio.ts';
import { oidcActivo } from '#lib/server/auth/oidc-propio.ts';

/*
 * Por dónde entra quien mira y para qué nombre es el certificado. El certificado
 * del nodo solo vale para la dirección de la consola: quien entra por otra (su
 * IP, casi siempre) ve el aviso del navegador aunque instale la raíz, y lo
 * vuelve a ver cada vez que Caddy renueva el certificado (dura 12 horas). No es
 * un fallo que se pueda quitar desde aquí: se dice, con lo que sí lo quita.
 */
function entrada(anfitrion: string, publico: string | null) {
	const nombre = nombreConsola();
	const por = anfitrion.toLowerCase();
	/* El nombre público lleva un certificado de confianza: por ahí el navegador no avisa. */
	if (!nombre || por === nombre.toLowerCase() || por === publico) return null;
	return { por: anfitrion, nombre, ip: normalizarIp(anfitrion) };
}

/*
 * Entrando por el nombre público, Entra y OIDC vuelven a ese nombre: su redirect URI
 * tiene que estar también en la app del proveedor (auth/login, origen-peticion.ts).
 * Las que hay que añadir, para enseñarlas mientras esté encendido.
 */
async function vueltasPublicas(nombre: string | null) {
	if (!nombre) return null;
	const [entra, oidc] = await Promise.all([
		configActiva().catch(() => null),
		oidcActivo().catch(() => null)
	]);
	const r = {
		entra: entra ? { uri: `https://${nombre}/auth/callback`, modo: entra.modo } : null,
		oidc: oidc ? `https://${nombre}/auth/oidc/callback` : null
	};
	return r.entra || r.oidc ? r : null;
}

/* La raíz del HTTPS de la consola y el paso a la CA propia del nodo (docs/diseno/ca-nodo.md). */
export const load = async ({ locals, url }) => {
	exigir(locals, 'ajustes');
	const ca = await leerCaNodo();
	const activa = raizActiva();
	const pendiente = ca?.modo === 'caddy' && ca.raiz && !ca.error ? ca.raiz : null;
	const np = await leerNombrePublico();
	const via = await viaDelNodo();
	return {
		publico: {
			via,
			/* Sin canal ni registro: a dónde mandar a quien quiere encenderlo. */
			registrable: via ? false : await puedeRegistrarse(),
			activo: !!np?.activo,
			ip: np?.ip ?? (await ipSugerida().catch(() => null)),
			nombre: np?.nombre ?? null,
			caduca: np?.caduca ?? null,
			estado: np?.estado ?? null,
			detalle: np?.detalle ?? null,
			actualizado: np?.actualizado ?? null,
			falloNodo: np?.falloNodo ?? null,
			/* Para el aviso de DNS rebinding: la que dijo el panel o la que sale del nombre. */
			zona: (np ? zonaDe(np) : null) ?? ZONA_POR_DEFECTO,
			vueltas: np?.activo ? await vueltasPublicas(np.nombre ?? null) : null
		},
		ficheros: env.TLS_MODO === 'ficheros' || ca?.modo === 'ficheros',
		/* null: entra por el nombre del certificado. */
		entrada: entrada(url.hostname, np?.activo ? (np.nombre ?? null) : null),
		modo: ca?.modo ?? null,
		direccion: ca?.direccion ?? (env.ORIGIN ? new URL(env.ORIGIN).hostname : null),
		error: ca?.error ?? null,
		informado: ca?.informado ?? null,
		activa: activa ? { huella: huellaDe(activa), nombre: nombreDe(activa) } : null,
		nueva: pendiente ? { huella: ca!.huella, nombre: nombreDe(pendiente) } : null,
		aprobada: ca?.aprobada ?? null,
		resultado: ca?.resultado ?? null,
		anterior: ca?.anterior ?? null,
		sensores: pendiente ? await sensoresSinRaizNueva() : []
	};
};

export const actions = {
	activarPublico: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const r = await activar(String(f.get('ip') ?? ''), u.correo);
		if (!r.ok) return fail(400, { error: r.error, ip: String(f.get('ip') ?? '').slice(0, 64) });
		redirect(303, '/settings/certificate?publico=1#public-address');
	},
	desactivarPublico: async ({ locals }) => {
		const u = exigir(locals, 'ajustes');
		await desactivar(u.correo);
		redirect(303, '/settings/certificate#public-address');
	},
	confirmar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		if (f.get('instalada') !== 'si')
			return fail(400, {
				error: 'Confirm that the new root is installed on the computers that open the console.'
			});
		const r = await aprobarCambio(
			u.correo,
			String(f.get('huella') ?? ''),
			f.get('cortarSensores') === 'si'
		);
		if (!r.ok) return fail(400, { error: r.error });
		redirect(303, '/settings/certificate?confirmada=1');
	}
};

import { fail, redirect } from '@sveltejs/kit';
import { exigir } from '$lib/server/auth/permisos';
import { ROLES } from '$lib/server/auth/permisos';
import {
	MIN_CLAVE,
	crear,
	fijarRoles,
	listar,
	loginLocalHabilitado,
	restablecer,
	retirar
} from '$lib/server/auth/local';
import {
	exigido,
	restablecerSegundoFactor,
	resumenPorUsuario
} from '$lib/server/auth/segundo-factor';
import {
	darCredenciales,
	olvidarPeticionDar,
	peticionesDarCredenciales,
	separacionCredenciales
} from '$lib/server/banca';

export const load = async ({ locals }) => {
	exigir(locals, 'ajustes');
	/* Si el nodo no admite login local, no hay nada que gestionar aquí. */
	if (!loginLocalHabilitado()) redirect(303, '/settings');
	const factores = await resumenPorUsuario();
	const pedidas = await peticionesDarCredenciales();
	return {
		roles: ROLES,
		minimo: MIN_CLAVE,
		exigido: await exigido(),
		usuarios: (await listar()).map((u) => ({
			...u,
			segundoFactor: factores.get(u.id) ?? { passkey: 0, totp: 0 },
			/* Quién pidió darle el rol `credenciales` y cuándo, si espera a otro administrador. */
			credencialesPedidas: pedidas.get(u.id) ?? null,
			creada: u.creada.toISOString(),
			ultimoAcceso: u.ultimoAcceso?.toISOString() ?? null,
			bloqueadoHasta: u.bloqueadoHasta?.toISOString() ?? null
		}))
	};
};

/* El login local tiene que estar activo para tocar usuarios locales (no solo en el load). */
const apagado = () => fail(409, { error: 'Local sign-in is not enabled on this node.' });

/*
 * Con la separación de credenciales del perfil bancario encendida, un solo
 * administrador no da el rol `credenciales` (ni a otro ni a sí mismo) ni toma la
 * cuenta de quien lo tiene (hallazgo 1 de la auditoría de código del 2026-11-27):
 * - darlo, al crear o al cambiar roles, es una petición que confirma otro
 *   administrador (banca.ts → darCredenciales); hasta entonces, sin ese rol;
 * - restablecerle la contraseña o el segundo factor a quien lo tiene se lo quita:
 *   quien restablece sabe la contraseña nueva. Volver a darlo, otra vez entre dos.
 */
const CREDENCIALES = 'credenciales';
const sinCredenciales = (roles: string[]) => {
	const r = roles.filter((x) => x !== CREDENCIALES);
	/* `credenciales` se suma a otro rol: si era el único, se queda de lector. */
	return r.length ? r : ['lector'];
};
const ESPERA = 'Another administrator has to confirm the Credential viewer role within 24 hours.';
const MISMA = 'You requested the Credential viewer role: another administrator has to confirm it.';

async function quitarCredencialesAlRestablecer(quien: string, id: string) {
	if (!(await separacionCredenciales())) return '';
	await olvidarPeticionDar(id);
	const u = (await listar()).find((x) => x.id === id);
	if (!u?.roles.includes(CREDENCIALES)) return '';
	const r = await fijarRoles(quien, id, sinCredenciales(u.roles));
	return r.ok
		? ' The Credential viewer role was removed: giving it back needs two administrators.'
		: '';
}

export const actions = {
	crear: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		if (!loginLocalHabilitado()) return apagado();
		const f = await request.formData();
		const pedidos = f.getAll('rol').map(String);
		const separada = pedidos.includes(CREDENCIALES) && (await separacionCredenciales());
		const r = await crear(u.correo, {
			usuario: String(f.get('usuario') ?? ''),
			nombre: String(f.get('nombre') ?? ''),
			correo: String(f.get('correo') ?? ''),
			roles: separada ? sinCredenciales(pedidos) : pedidos,
			clave: String(f.get('clave') ?? '')
		});
		if (!r.ok) return fail(400, { error: r.error });
		const creado = 'User created. They will have to change the password on first sign-in.';
		if (!separada) return { mensaje: creado };
		await darCredenciales(u.correo, r.id, String(f.get('usuario') ?? ''));
		return { mensaje: `${creado} ${ESPERA}` };
	},
	restablecer: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const id = String(f.get('id') ?? '');
		const r = await restablecer(u.correo, id, String(f.get('clave') ?? ''));
		if (!r.ok) return fail(400, { error: r.error });
		const quitado = await quitarCredencialesAlRestablecer(u.correo, id);
		return {
			mensaje: `Password reset. The user will have to change it on next sign-in.${quitado}`
		};
	},
	roles: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const id = String(f.get('id') ?? '');
		let roles = f.getAll('rol').map(String);
		let espera = '';
		if (roles.includes(CREDENCIALES) && (await separacionCredenciales())) {
			const actual = (await listar()).find((x) => x.id === id);
			if (!actual) return fail(400, { error: 'That user no longer exists.' });
			if (!actual.roles.includes(CREDENCIALES)) {
				const d = await darCredenciales(u.correo, id, actual.usuario);
				if (d !== 'confirmada') {
					roles = sinCredenciales(roles);
					espera = d === 'pedida' ? ESPERA : MISMA;
				}
			}
		}
		const r = await fijarRoles(u.correo, id, roles);
		if (!r.ok) return fail(400, { error: r.error });
		return { mensaje: espera ? `Roles updated. ${espera}` : 'Roles updated.' };
	},
	/* Perdió el móvil o la passkey: fuera sus factores; da de alta uno nuevo al entrar. */
	segundoFactor: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		if (!loginLocalHabilitado()) return apagado();
		const id = String((await request.formData()).get('id') ?? '');
		const r = await restablecerSegundoFactor(u.correo, u.oid, id);
		if (!r.ok) return fail(400, { error: r.error });
		const quitado = await quitarCredencialesAlRestablecer(u.correo, id);
		return {
			mensaje: `Two-factor authentication reset. The user sets it up again on next sign-in.${quitado}`
		};
	},
	retirar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const r = await retirar(u.correo, String((await request.formData()).get('id') ?? ''));
		return r.ok ? { mensaje: 'User removed.' } : fail(400, { error: r.error });
	}
};

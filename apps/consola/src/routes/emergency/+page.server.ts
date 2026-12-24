// SPDX-License-Identifier: AGPL-3.0-only
import { fail } from '@sveltejs/kit';
import { abrir } from '#lib/server/auth/sesion.ts';
import { canjearCodigoEmergencia } from '#lib/server/emergencia.ts';

/*
 * Entrar con el código de emergencia (el que enseñó el instalador). No se
 * redirige: la respuesta trae el código siguiente, que hay que enseñar una vez
 * antes de seguir, porque el que se ha usado ya no vale.
 */
/* Sin dirección fiable (proxy mal puesto) no se rompe: cae en la clave compartida del freno. */
function ipDe(getClientAddress: () => string): string {
	try {
		return getClientAddress() || 'sin-ip';
	} catch {
		return 'sin-ip';
	}
}

export const actions = {
	codigo: async ({ request, cookies, getClientAddress }) => {
		const codigo = String((await request.formData()).get('codigo') ?? '').slice(0, 80);
		const r = await canjearCodigoEmergencia(codigo, ipDe(getClientAddress));
		if (!r.ok)
			return fail(r.motivo === 'frenado' ? 429 : 400, {
				error:
					r.motivo === 'frenado'
						? 'Too many attempts. Wait 15 minutes.'
						: 'That code is not valid for this node.'
			});
		await abrir(cookies, {
			oid: 'emergencia:codigo',
			correo: 'emergency · code',
			nombre: 'emergency · code',
			roles: ['admin'],
			soporte: false
		});
		return { nuevo: r.nuevo };
	}
};

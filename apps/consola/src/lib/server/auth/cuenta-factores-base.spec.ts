// SPDX-License-Identifier: AGPL-3.0-only
/*
 * «Mi cuenta» (routes/account) contra una base de verdad (auditoría C37): con
 * solo la sesión no se da de alta un factor nuevo; hace falta la contraseña de
 * ahora, para la app de autenticación y antes del reto de la passkey.
 * DATABASE_URL (del entorno o de .env); si no hay, se salta. Prefijo zz-cuentaf.
 */
import { readFileSync } from 'node:fs';
import type { Cookies } from '@sveltejs/kit';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* Sin .env: vale el DATABASE_URL del entorno, si lo hay. */
}
const hayBase = !!process.env.DATABASE_URL;
process.env.CLAVE_SECRETOS ||= 'ab'.repeat(32);
process.env.LOGIN_LOCAL = '1';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('../db') : ({} as never);
const local = hayBase ? await import('./local') : ({} as never);
const sf = hayBase ? await import('./segundo-factor') : ({} as never);
const totp = await import('./totp');
const pagina = hayBase ? await import('../../../routes/account/+page.server') : ({} as never);
const opciones = hayBase
	? await import('../../../routes/account/passkey/options/+server')
	: ({} as never);
const { like } = await import('drizzle-orm');

const P = 'zz-cuentaf';
const CLAVE = 'una contraseña bastante larga';

const galletas = () =>
	({ get: () => undefined, set: () => {}, delete: () => {} }) as unknown as Cookies;

describe.skipIf(!hayBase)('Mi cuenta: dar de alta un factor pide la contraseña', () => {
	let id = '';
	let locals: App.Locals;
	beforeAll(async () => {
		await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.usuario, `${P}%`));
		const r = await local.crear('tester', {
			usuario: `${P}-ana`,
			nombre: 'Ana',
			correo: 'ana@ejemplo.com',
			roles: ['operador'],
			clave: CLAVE
		});
		if (!r.ok) throw new Error(r.error);
		id = r.id;
		locals = {
			usuario: { oid: `local:${id}`, correo: 'ana@ejemplo.com', nombre: 'Ana', roles: ['operador'] }
		} as unknown as App.Locals;
	});
	afterAll(async () => {
		await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.usuario, `${P}%`));
	});

	const formulario = (campos: Record<string, string>) => {
		const f = new FormData();
		for (const [k, v] of Object.entries(campos)) f.set(k, v);
		return new Request('https://nodo.prueba/account', { method: 'POST', body: f });
	};

	it('app de autenticación: sin la contraseña, 400 y ningún factor; con ella, sí', async () => {
		const secreto = totp.generarSecreto();
		const codigo = () => totp.codigo(totp.desdeBase32(secreto)!, totp.pasoDe(Date.now()));
		const sin = await pagina.actions.confirmarTotp({
			request: formulario({ secreto, codigo: codigo() }),
			locals
		} as never);
		expect(sin).toMatchObject({ status: 400 });
		expect(await sf.factores(id)).toHaveLength(0);

		const mal = await pagina.actions.confirmarTotp({
			request: formulario({ secreto, codigo: codigo(), clave: 'no es esta' }),
			locals
		} as never);
		expect(mal).toMatchObject({ status: 400 });
		expect(await sf.factores(id)).toHaveLength(0);

		const bien = await pagina.actions.confirmarTotp({
			request: formulario({ secreto, codigo: codigo(), clave: CLAVE }),
			locals
		} as never);
		expect(bien).toMatchObject({ mensaje: 'Authenticator app added.' });
		expect(await sf.factores(id)).toHaveLength(1);
	});

	it('passkey: sin la contraseña no hay reto', async () => {
		const pedir = (cuerpo: unknown) =>
			opciones.POST({
				url: new URL('https://nodo.prueba/account/passkey/options'),
				cookies: galletas(),
				locals,
				request: new Request('https://nodo.prueba/account/passkey/options', {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify(cuerpo)
				})
			} as never);
		await expect(pedir({})).rejects.toMatchObject({ status: 400 });
		await expect(pedir({ clave: 'no es esta' })).rejects.toMatchObject({ status: 400 });
		const r = await pedir({ clave: CLAVE });
		expect(r.status).toBe(200);
		expect((await r.json()).challenge).toBeTruthy();
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los retos de la llave de emergencia (auditoría 2026-11-14, h01/h02), contra una
 * base de verdad y con WebAuthn simulado: los de alta y los de entrada van en
 * almacenes distintos, y entrar con una llave cierra las demás sesiones de esa
 * llave. DATABASE_URL (del entorno o de .env); si no hay, se salta.
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* Sin .env: vale el DATABASE_URL del entorno, si lo hay. */
}
const hayBase = !!process.env.DATABASE_URL;

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

/* Cada reto sale distinto; la verificación pasa siempre y la llave es la que dice la respuesta. */
let n = 0;
vi.mock('@simplewebauthn/server', () => ({
	generateRegistrationOptions: async () => ({ challenge: `alta-${++n}` }),
	generateAuthenticationOptions: async () => ({ challenge: `entrada-${++n}` }),
	verifyRegistrationResponse: async ({ response }: { response: { id: string } }) => ({
		verified: true,
		registrationInfo: {
			credential: { id: response.id, publicKey: new Uint8Array([1]), counter: 0 }
		}
	}),
	verifyAuthenticationResponse: async () => ({
		verified: true,
		authenticationInfo: { newCounter: 1 }
	})
}));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const em = hayBase ? await import('./emergencia') : ({} as never);
const { eq, like } = await import('drizzle-orm');

const PREFIJO = `zz-retos-${Date.now()}`;
const respuesta = (id: string) => ({ id }) as never;

describe.skipIf(!hayBase)('retos de la llave de emergencia', () => {
	afterEach(async () => {
		await db.delete(s.sesiones).where(like(s.sesiones.oid, `emergencia:${PREFIJO}%`));
		await db.delete(s.llavesEmergencia).where(like(s.llavesEmergencia.id, `${PREFIJO}%`));
	});

	const llave = async (id: string) =>
		db.insert(s.llavesEmergencia).values({
			id,
			clavePublica: 'AQ==',
			nombre: id,
			registradaPor: 'pruebas'
		});

	it('pedir retos de entrada en bucle no echa el de alta que está en curso', async () => {
		await llave(`${PREFIJO}-a`);
		const { reto } = await em.opcionesRegistro('consola.example', 'nueva', 'ana@cliente.es');
		for (let i = 0; i < em.MAX_RETOS + 5; i++) await em.opcionesEntrada('consola.example');
		const r = await em.registrar(
			reto,
			respuesta(`${PREFIJO}-b`),
			'https://consola.example',
			'consola.example'
		);
		expect(r).toEqual({ ok: true });
	});

	it('un reto de un tipo no sirve para el otro', async () => {
		await llave(`${PREFIJO}-c`);
		const entrada = (await em.opcionesEntrada('consola.example'))!.reto;
		const alta = (await em.opcionesRegistro('consola.example', 'nueva', 'ana@cliente.es')).reto;
		expect(
			(
				await em.registrar(
					entrada,
					respuesta(`${PREFIJO}-d`),
					'https://consola.example',
					'consola.example'
				)
			).ok
		).toBe(false);
		expect(
			await em.verificarEntrada(
				alta,
				respuesta(`${PREFIJO}-c`),
				'https://consola.example',
				'consola.example'
			)
		).toBeNull();
	});

	it('entrar con una llave cierra las demás sesiones abiertas con ella', async () => {
		const id = `${PREFIJO}-e`;
		await llave(id);
		await db.insert(s.sesiones).values({
			id: `${PREFIJO}-sesion`,
			oid: `emergencia:${id}`,
			correo: 'emergency',
			nombre: 'Emergency',
			roles: ['admin'],
			soporte: false
		});
		const { reto } = (await em.opcionesEntrada('consola.example'))!;
		const l = await em.verificarEntrada(
			reto,
			respuesta(id),
			'https://consola.example',
			'consola.example'
		);
		expect(l?.id).toBe(id);
		const [f] = await db
			.select()
			.from(s.sesiones)
			.where(eq(s.sesiones.id, `${PREFIJO}-sesion`));
		expect(f.cerrada).not.toBeNull();
	});
});

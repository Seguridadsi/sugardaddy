// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Actualizaciones de seguridad sin registro en Community (D4 del plan del CRA): un nodo sin
 * panel y sin registro instala de serie las versiones firmadas de ultima-community.json;
 * quien apaga la actualización automática deja de recibirlas. La firma se verifica igual que
 * siempre. DATABASE_URL (del entorno o de .env); si no hay, se salta.
 */
import { readFileSync } from 'node:fs';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { firmarRelease, generarClaves, type Release } from '@sugardaddy/canal';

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

const kino = generarClaves();
const otro = generarClaves();
const D = '@sha256:' + 'c'.repeat(64);
const release = (version: string, registro = 'ghcr.io/seguridadsi'): Release => ({
	version,
	publicada: '2026-11-30T10:00:00Z',
	notas: 'x',
	servicios: { consola: `${registro}/sugardaddy-consola${D}` }
});
const sirve = (cuerpo: unknown) =>
	vi.stubGlobal(
		'fetch',
		vi.fn(async () => new Response(JSON.stringify(cuerpo)))
	);

describe.skipIf(!hayBase)('Community se actualiza sin registro', async () => {
	const { db, schema: s } = await import('./db');
	const { eq, inArray } = await import('drizzle-orm');
	const { considerarCommunity, actualizacion } = await import('./canal');
	const { autoActualizar, guardarAutoActualizar } = await import('./consultas');

	const CLAVES = ['auto-actualizar', 'canal', 'actualizacion', 'registro'];
	const antes = {
		clave: process.env.PUBLICACION_CLAVE_PUBLICA,
		claves: process.env.PUBLICACION_CLAVES,
		version: process.env.SUGARDADDY_VERSION
	};
	const limpiar = () => db.delete(s.ajustes).where(inArray(s.ajustes.clave, CLAVES));

	beforeEach(async () => {
		await limpiar();
		process.env.PUBLICACION_CLAVE_PUBLICA = kino.publica;
		delete process.env.PUBLICACION_CLAVES;
		process.env.SUGARDADDY_VERSION = '0.33.0';
	});
	afterEach(() => vi.unstubAllGlobals());
	afterAll(async () => {
		await limpiar();
		for (const [k, v] of [
			['PUBLICACION_CLAVE_PUBLICA', antes.clave],
			['PUBLICACION_CLAVES', antes.claves],
			['SUGARDADDY_VERSION', antes.version]
		] as const)
			if (v === undefined) delete process.env[k];
			else process.env[k] = v;
	});

	it('de serie, sin registro ni correo, la actualización automática está encendida', async () => {
		expect(await autoActualizar()).toMatchObject({ activo: true, correo: null });
		const [fila] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'registro'));
		expect(fila).toBeUndefined();
	});

	it('una versión firmada mayor queda pendiente para el actualizador, sin registro', async () => {
		sirve(firmarRelease(kino.privada, release('0.34.0')));
		expect(await considerarCommunity()).toEqual({ visto: 'pendiente', version: '0.34.0' });
		expect(await actualizacion()).toMatchObject({ estado: 'pendiente', version: '0.34.0' });
	});

	it('la firma se sigue exigiendo: una firmada por otra clave no se acepta', async () => {
		sirve(firmarRelease(otro.privada, release('0.34.0')));
		expect(await considerarCommunity()).toMatchObject({ visto: 'rechazada' });
		expect((await actualizacion()).estado).toBe('al-dia');
	});

	it('una de Cloud no es para un nodo Community', async () => {
		sirve(firmarRelease(kino.privada, release('0.34.0', 'ejemplo.azurecr.io')));
		expect(await considerarCommunity()).toMatchObject({ visto: 'rechazada' });
		expect((await actualizacion()).estado).toBe('al-dia');
	});

	it('quien la apaga no recibe nada, y al encenderla vuelve', async () => {
		await guardarAutoActualizar('admin@n.es', {
			decidido: false,
			activo: false,
			correo: null,
			consentimiento: null
		});
		const f = vi.fn(
			async () => new Response(JSON.stringify(firmarRelease(kino.privada, release('0.34.0'))))
		);
		vi.stubGlobal('fetch', f);
		expect(await considerarCommunity()).toEqual({ visto: 'no-aplica' });
		expect(f).not.toHaveBeenCalled();
		await guardarAutoActualizar('admin@n.es', {
			decidido: false,
			activo: true,
			correo: null,
			consentimiento: new Date().toISOString()
		});
		expect(await considerarCommunity()).toEqual({ visto: 'pendiente', version: '0.34.0' });
	});
});

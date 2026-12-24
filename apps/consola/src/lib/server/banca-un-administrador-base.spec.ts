// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Decisión de Kino del 2026-12-02 (hallazgo C02 de la auditoría de código del
 * 2026-11-27 aceptado): la separación de credenciales del perfil bancario la
 * enciende y la apaga un solo administrador, aunque queden filas de la antigua
 * petición entre dos. Contra una base de verdad (DATABASE_URL de .env); si no
 * hay, se salta.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* sin .env */
}
const hayBase = !!process.env.DATABASE_URL;
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const banca = hayBase ? await import('./banca') : ({} as never);
const ruta = hayBase ? await import('../../routes/settings/+page.server') : null;
const { inArray, like } = await import('drizzle-orm');
const { borrarAuditoriaDePrueba } = hayBase
	? await import('./db/pruebas-auditoria')
	: ({} as never);

const P = 'zz-separacion-uno';
const CLAVES = [
	'separacion-credenciales',
	'separacion-credenciales.apagar',
	'separacion-credenciales.dar:zz'
];

async function separacion(activa: boolean) {
	const f = new FormData();
	f.append('activa', activa ? 'si' : 'no');
	return (ruta!.actions as Record<string, (e: unknown) => Promise<unknown>>).separacionCredenciales(
		{
			request: new Request('http://consola/settings', { method: 'POST', body: f }),
			locals: {
				usuario: { nombre: P, correo: `${P}@ejemplo.com`, roles: ['admin'] },
				modoDesarrollo: false
			}
		}
	);
}

describe.skipIf(!hayBase)('separación de credenciales: basta un administrador', () => {
	beforeEach(async () => {
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, CLAVES));
	});
	afterAll(async () => {
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, CLAVES));
		await borrarAuditoriaDePrueba(db, like(s.auditoria.quien, `${P}%`));
	});

	it('el mismo administrador la enciende y la apaga, cada vez con una sola acción', async () => {
		await separacion(true);
		expect(await banca.separacionCredenciales(0)).toBe(true);
		/* Restos de la versión de dos administradores: no cambian nada. */
		await db.insert(s.ajustes).values([
			{ clave: 'separacion-credenciales.apagar', valor: { por: 'otro', cuando: '2026-12-01' } },
			{ clave: 'separacion-credenciales.dar:zz', valor: { por: 'otro', cuando: '2026-12-01' } }
		]);
		const r = (await separacion(false)) as { mensaje: string };
		expect(r.mensaje).toMatch(/can reveal credentials again/);
		expect(await banca.separacionCredenciales(0)).toBe(false);
		expect((await banca.estadoBanca()).separacion).toBe(false);
	});
});

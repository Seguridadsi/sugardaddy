// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El tope de tiempo de las consultas pesadas de Events: una consulta que pasa del
 * límite la corta Postgres (57014) y sale como BusquedaLenta, sin dejar el tope
 * puesto en la conexión del grupo. Contra una base de verdad (se salta si no hay).
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';

let hayBase = false;
try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
	hayBase = !!process.env.DATABASE_URL;
} catch {
	hayBase = false;
}
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db } = hayBase ? await import('./db') : ({} as never);
const { conTope, BusquedaLenta, eventos } = hayBase ? await import('./consultas') : ({} as never);
const { sql } = await import('drizzle-orm');

describe.skipIf(!hayBase)('tope de tiempo de Events', () => {
	it('corta una consulta lenta y avisa con BusquedaLenta', async () => {
		const t0 = Date.now();
		await expect(conTope(150, (cx) => cx.execute(sql`select pg_sleep(5)`))).rejects.toBeInstanceOf(
			BusquedaLenta
		);
		expect(Date.now() - t0).toBeLessThan(2000);
	});

	it('una consulta rápida pasa y el tope no se queda en la conexión', async () => {
		const r = await conTope(150, (cx) => cx.execute(sql`select 1 as x`));
		expect(r[0].x).toBe(1);
		/* Sin tope, una consulta más larga que el anterior no se corta. */
		await db.execute(sql`select pg_sleep(0.4)`);
		const [{ t }] = await db.execute(sql`select current_setting('statement_timeout') as t`);
		expect(t).toBe('0');
	});

	it('la búsqueda libre y la de IP funcionan por el mismo camino', async () => {
		expect(await eventos({ q: 'zz-no-existe-tope' })).toEqual([]);
		expect(await eventos({ q: '203.0.113.99' })).toEqual([]);
	});
});

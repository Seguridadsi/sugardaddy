// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lists con la lista común del panel (decenas de miles de IP): la página se lee de
 * doscientas en doscientas y los recuentos salen de la base, no de leer la tabla
 * entera. Contra una base de verdad (DATABASE_URL del entorno o de .env; si no hay, se
 * salta). Todo lleva el prefijo zz-lpag y se limpia al final.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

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

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { listasDe, FILAS_LISTAS } = hayBase ? await import('./consultas') : ({} as never);
const { listaComunEnEspera } = hayBase ? await import('./inteligencia') : ({} as never);
const { like } = await import('drizzle-orm');

const P = 'zz-lpag';
const N_NEGRA = 450;
const N_BLANCA = 30;
const N_ESPERA = 260;

async function limpiar() {
	await db.delete(s.listas).where(like(s.listas.valor, `${P}%`));
	await db.delete(s.listaComunEspera).where(like(s.listaComunEspera.valor, `${P}%`));
}

describe.skipIf(!hayBase)('Lists por páginas', () => {
	let base = { negra: 0, blanca: 0 };
	let blancas: number[] = [];

	beforeAll(async () => {
		await limpiar();
		base = (await listasDe('negra')).cuentas;
		const mas = (n: number, lista: 'negra' | 'blanca', ambito: 'local' | 'global') =>
			Array.from({ length: n }, (_, i) => ({
				valor: `${P}-${lista}-${String(i).padStart(4, '0')}.example`,
				clase: 'dominio' as const,
				lista,
				ambito,
				motivo: 'prueba',
				caduca: null,
				quien: 'prueba'
			}));
		for (let i = 0; i < N_NEGRA; i += 150)
			await db.insert(s.listas).values(mas(N_NEGRA, 'negra', 'global').slice(i, i + 150));
		blancas = (
			await db
				.insert(s.listas)
				.values(mas(N_BLANCA, 'blanca', 'local'))
				.returning({ id: s.listas.id })
		).map((x) => x.id);
		await db.insert(s.listaComunEspera).values(
			Array.from({ length: N_ESPERA }, (_, i) => ({
				valor: `${P}-espera-${String(i).padStart(4, '0')}`,
				motivo: 'prueba',
				caduca: new Date(Date.now() + 86_400_000),
				recibida: new Date(Date.UTC(2026, 11, 1, 0, 0, i))
			}))
		);
	});
	afterAll(limpiar);

	it('una página trae como mucho FILAS_LISTAS y los recuentos cuentan la tabla entera', async () => {
		const r = await listasDe('negra', { pagina: 1 });
		expect(r.entradas).toHaveLength(FILAS_LISTAS);
		expect(r.cuentas.negra).toBe(base.negra + N_NEGRA);
		expect(r.cuentas.blanca).toBe(base.blanca + N_BLANCA);
		expect(r.paginas).toBe(Math.ceil((base.negra + N_NEGRA) / FILAS_LISTAS));
	});

	it('las páginas no repiten ni se saltan filas, aunque el creado coincida (misma sentencia)', async () => {
		const vistos = new Set<number>();
		const { paginas } = await listasDe('negra');
		for (let p = 1; p <= paginas; p++)
			for (const e of (await listasDe('negra', { pagina: p })).entradas) {
				expect(vistos.has(e.id), `fila ${e.id} repetida`).toBe(false);
				vistos.add(e.id);
			}
		expect(vistos.size).toBe(base.negra + N_NEGRA);
	});

	it('una página fuera de rango o rara se ajusta, no falla', async () => {
		const { paginas } = await listasDe('negra');
		expect((await listasDe('negra', { pagina: 9999 })).pagina).toBe(paginas);
		for (const p of [0, -3, Number.NaN, 1.7])
			expect((await listasDe('negra', { pagina: p })).pagina, String(p)).toBeGreaterThanOrEqual(1);
	});

	it('los ids ya pasados a Orígenes no salen en la blanca ni se cuentan; la negra no cambia', async () => {
		const fuera = blancas.slice(0, 12);
		const r = await listasDe('blanca', { excluir: [...fuera, 987_654_321] });
		expect(r.cuentas.blanca).toBe(base.blanca + N_BLANCA - 12);
		const ids = new Set(r.entradas.map((e) => e.id));
		for (const id of fuera) expect(ids.has(id)).toBe(false);
		expect(r.entradas.filter((e) => e.valor.startsWith(P))).toHaveLength(N_BLANCA - 12);
		expect(r.cuentas.negra).toBe(base.negra + N_NEGRA);
		/* Lo que no es un entero seguro se ignora (no llega a escribirse en la sentencia). */
		expect(
			(await listasDe('blanca', { excluir: [Number.NaN, Infinity, 1e20] })).cuentas.blanca
		).toBe(base.blanca + N_BLANCA);
	});

	it('la espera de la lista común: las más antiguas, con tope, y el total entero', async () => {
		const e = await listaComunEnEspera();
		expect(e.entradas).toHaveLength(200);
		expect(e.total).toBeGreaterThanOrEqual(N_ESPERA);
		expect(e.entradas.map((x) => x.recibida)).toEqual(
			[...e.entradas.map((x) => x.recibida)].sort()
		);
		expect((await listaComunEnEspera(1)).entradas).toHaveLength(1);
	});
});

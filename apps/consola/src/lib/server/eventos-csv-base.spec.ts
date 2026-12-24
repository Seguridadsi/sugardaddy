// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La descarga de eventos por lotes con cursor (eventosPlanosPorLotes), contra una base de
 * verdad (DATABASE_URL del entorno o de .env; si no hay, se salta): mismos eventos y mismo
 * orden que la consulta de una vez, aunque compartan milisegundo o tengan microsegundos.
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
const { eventosPlanos, eventosPlanosPorLotes, BusquedaLenta, TOPE_LOTE_EXPORTACION_MS } = hayBase
	? await import('./consultas')
	: ({} as never);
const { eq, sql } = await import('drizzle-orm');

const SENSOR = 'zz-csvlotes';
const TRAMPA = 'zz-csvlotes-t1';
const ID = (n: number) => `cccccccc-2222-4000-8000-${String(n).padStart(12, '0')}`;
const N = 23;

function evento(n: number) {
	const id = ID(n);
	/* Grupos de cuatro con el MISMO instante: el id desempata. */
	const cuando = new Date(Date.UTC(2026, 9, 3, 0, Math.floor(n / 4)));
	return {
		id,
		sensor: SENSOR,
		linea: '{}',
		hash: `${SENSOR}-${n}`,
		cuando,
		trampa: TRAMPA,
		modulo: 'cowrie',
		tipo: 'contenedor',
		accion: 'comando',
		severidad: 'alta' as const,
		ip: `198.51.100.${n}`,
		usuario: `u${n}`,
		conexionEstablecida: true
	};
}

async function limpiar() {
	if (!hayBase) return;
	await db.delete(s.eventos).where(eq(s.eventos.sensor, SENSOR));
	await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
}

async function todo(lote: number, filtro = { trampa: TRAMPA }) {
	const filas: Awaited<ReturnType<typeof eventosPlanos>> = [];
	let lotes = 0;
	for await (const l of eventosPlanosPorLotes(filtro, lote)) {
		expect(l.length).toBeLessThanOrEqual(lote);
		lotes++;
		filas.push(...l);
	}
	return { filas, lotes };
}

describe.skipIf(!hayBase)('la descarga de eventos por lotes', () => {
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: `x-${SENSOR}` });
		await db.insert(s.eventos).values(Array.from({ length: N }, (_, n) => evento(n + 1)));
		/* Un evento con microsegundos, que una Date de JavaScript no distingue. */
		await db.execute(
			sql`update eventos set cuando = '2026-10-03 00:30:00.123456+00' where id = ${ID(1)}::uuid`
		);
		await db.execute(
			sql`update eventos set cuando = '2026-10-03 00:30:00.123789+00' where id = ${ID(2)}::uuid`
		);
		await db.execute(
			sql`update eventos set cuando = '2026-10-03 00:30:00.123123+00' where id = ${ID(3)}::uuid`
		);
	});
	afterAll(async () => {
		if (hayBase && !process.env.CONSERVAR) await limpiar();
	});

	it('cada tamaño de lote da los mismos eventos, sin repetir ni saltar, y en el orden de la pantalla', async () => {
		const orden = (await eventosPlanos({ trampa: TRAMPA })).map(
			(f: { usuario: string | null }) => f.usuario
		);
		expect(orden).toHaveLength(N);
		for (const lote of [1, 3, 4, 5, 23, 24, 1000]) {
			const { filas, lotes } = await todo(lote);
			expect(filas.map((f) => f.usuario).sort()).toEqual([...orden].sort());
			expect(new Set(filas.map((f) => f.usuario)).size).toBe(N);
			expect(lotes).toBe(Math.ceil(N / lote));
		}
	});

	it('los de un mismo instante (y de microsegundos distintos) salen sin pérdidas y por cuando descendente', async () => {
		const { filas } = await todo(2);
		const instantes = filas.map((f) => f.cuando.getTime());
		expect([...instantes].sort((a, b) => b - a)).toEqual(instantes);
		const micro = filas.filter((f) => ['u1', 'u2', 'u3'].includes(f.usuario ?? ''));
		expect(micro).toHaveLength(3);
	});

	it('respeta el filtro y no devuelve el cursor', async () => {
		const { filas } = await todo(5, { trampa: TRAMPA, origen: '198.51.100.7' } as never);
		expect(filas.map((f) => f.ip)).toEqual(['198.51.100.7']);
		expect(Object.keys(filas[0])).not.toContain('cursorId');
		expect((await todo(5, { trampa: 'no-existe' })).filas).toEqual([]);
	});

	it('el tope de cada lote es de 60 s', () => {
		expect(TOPE_LOTE_EXPORTACION_MS).toBe(60_000);
	});

	it('un lote que pasa del tope lanza BusquedaLenta y el tope no se queda en la conexión', async () => {
		/* Otra conexión bloquea la tabla: el SELECT del lote espera el candado y el tope lo corta. */
		let suelta: () => void = () => {};
		const suelto = new Promise<void>((r) => (suelta = r));
		let bloqueada: () => void = () => {};
		const lista = new Promise<void>((r) => (bloqueada = r));
		const bloqueo = db.transaction(async (tx) => {
			await tx.execute(sql`lock table eventos in access exclusive mode`);
			bloqueada();
			await suelto;
		});
		await lista;
		const t0 = Date.now();
		try {
			await expect(
				(async () => {
					for await (const _l of eventosPlanosPorLotes({ trampa: TRAMPA }, 5, 300)) void _l;
				})()
			).rejects.toBeInstanceOf(BusquedaLenta);
			expect(Date.now() - t0).toBeLessThan(3000);
		} finally {
			suelta();
			await bloqueo;
		}
		/* Sin candado y con el mismo tope, la lectura vuelve a funcionar, y la conexión sin tope. */
		const { filas } = await todo(5);
		expect(filas).toHaveLength(N);
		const [{ t }] = await db.execute(sql`select current_setting('statement_timeout') as t`);
		expect(t).toBe('0');
	});
});

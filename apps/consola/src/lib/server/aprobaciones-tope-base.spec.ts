// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Responses: las aprobaciones pendientes se leen con tope (FILAS_APROBACIONES, las más
 * recientes) y la página sabe cuántas quedan fuera. Contra una base de verdad
 * (DATABASE_URL del entorno o de .env; si no hay, se salta). Prefijo zz-aprtope.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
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
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { reglasYAprobaciones, FILAS_APROBACIONES } = hayBase
	? await import('./consultas')
	: ({} as never);
const { eq, like, sql } = await import('drizzle-orm');

const P = 'zz-aprtope';
const EXTRA = 37;

async function limpiar() {
	await db.delete(s.aprobaciones).where(like(s.aprobaciones.regla, `${P}%`));
	await db.delete(s.eventos).where(like(s.eventos.sensor, `${P}%`));
	await db.delete(s.reglas).where(like(s.reglas.id, `${P}%`));
	await db.delete(s.sensores).where(like(s.sensores.id, `${P}%`));
}

describe.skipIf(!hayBase)('Responses: aprobaciones pendientes con tope', () => {
	let previas = 0;

	beforeAll(async () => {
		await limpiar();
		previas = (
			await db
				.select({ n: sql<number>`count(*)::int` })
				.from(s.aprobaciones)
				.where(eq(s.aprobaciones.estado, 'pendiente'))
		)[0].n;
		const sensor = `${P}-s1`;
		await db.insert(s.sensores).values({ id: sensor, nombre: sensor, claveHash: 'h'.repeat(64) });
		await db.insert(s.reglas).values({
			id: `${P}-r1`,
			nombre: `${P} r1`,
			severidadMinima: 'baja',
			respuestas: [{ modulo: 'bloquear-ip', modo: 'aprobacion' }],
			activa: true
		});
		const n = FILAS_APROBACIONES + EXTRA;
		const evento = randomUUID();
		const ahora = Date.now();
		await db.insert(s.eventos).values({
			id: evento,
			sensor,
			linea: '{}',
			hash: 'a'.repeat(70),
			cuando: new Date(ahora),
			trampa: `${P}-t1`,
			modulo: 'cowrie',
			tipo: 'contenedor',
			accion: 'conexion',
			severidad: 'alta',
			ip: '203.0.113.7',
			conexionEstablecida: true,
			recibido: new Date(ahora)
		});
		const filas = Array.from({ length: n }, (_, i) => ({
			regla: `${P}-r1`,
			respuesta: 'bloquear-ip',
			objetivo: `198.51.100.${i % 250}-${i}`,
			evento,
			/* La i más alta es la más reciente. */
			creado: new Date(ahora + 1_000 + i * 1_000)
		}));
		for (let i = 0; i < n; i += 100)
			await db.insert(s.aprobaciones).values(filas.slice(i, i + 100));
	}, 60_000);

	afterAll(async () => {
		if (hayBase) await limpiar();
	});

	it('sale el tope, las más recientes primero, y dice cuántas quedan fuera', async () => {
		const r = await reglasYAprobaciones();
		expect(r.pendientes).toHaveLength(FILAS_APROBACIONES);
		expect(r.masPendientes).toBe(previas + EXTRA);
		/* La más reciente de las nuestras abre la lista; la más vieja de ellas queda fuera. */
		expect(r.pendientes[0].objetivo).toBe(
			`198.51.100.${(FILAS_APROBACIONES + EXTRA - 1) % 250}-${FILAS_APROBACIONES + EXTRA - 1}`
		);
		expect(r.pendientes.some((a) => a.objetivo.endsWith('-0'))).toBe(false);
	});

	it('con menos que el tope no queda nada fuera', async () => {
		await db.delete(s.aprobaciones).where(like(s.aprobaciones.regla, `${P}%`));
		const r = await reglasYAprobaciones();
		expect(r.masPendientes).toBe(Math.max(0, previas - FILAS_APROBACIONES));
		expect(r.pendientes.length).toBeLessThanOrEqual(FILAS_APROBACIONES);
	});
});

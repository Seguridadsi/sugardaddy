// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El relleno del atacante de los eventos de antes de la 0076 (rellenar-atacante.ts), contra
 * una base de verdad (DATABASE_URL de .env, como agentes-vistos-base.spec). Si no hay, se
 * salta. Todo empieza por zz-ra, y el relleno solo mira su sensor (--sensor), para no tocar
 * lo de otras pruebas.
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
const { rellenarAtacante } = await import('./rellenar-atacante');
const postgres = (await import('postgres')).default;
const { eq, inArray } = await import('drizzle-orm');

const SENSOR = 'zz-ra-sensor';
const HASTA = new Date('2090-02-01T00:00:00Z');
const id = (n: number) => `2b0e0000-0000-4000-8ab0-${String(n).padStart(12, '0')}`;

/* Una fila de eventos como las de antes de la 0076: sin atacante. */
function fila(n: number, detalle: unknown, extra: Record<string, unknown> = {}) {
	const linea =
		typeof detalle === 'string' ? detalle : JSON.stringify({ id: id(n), detalle, origen: {} });
	return {
		id: id(n),
		sensor: SENSOR,
		linea,
		hash: `zz-ra-${n}`,
		cuando: new Date('2090-01-10T00:00:00Z'),
		trampa: 'zz-ra-t',
		modulo: 'login-web',
		tipo: 'contenedor',
		accion: 'lectura',
		severidad: 'media' as const,
		ip: '203.0.113.20',
		conexionEstablecida: true,
		recibido: new Date('2090-01-10T00:00:00Z'),
		...extra
	};
}

async function limpiar() {
	await db.delete(s.eventos).where(eq(s.eventos.sensor, SENSOR));
	await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
}

describe.skipIf(!hayBase)('relleno del atacante de los eventos de antes de la 0076', () => {
	const sql = hayBase ? postgres(process.env.DATABASE_URL!, { max: 1 }) : (null as never);
	const atacantes = async () =>
		Object.fromEntries(
			(
				await db
					.select({ id: s.eventos.id, clase: s.eventos.atacanteClase, nombre: s.eventos.atacante })
					.from(s.eventos)
					.where(inArray(s.eventos.id, [1, 2, 3, 4, 5, 6].map(id)))
			).map((f) => [f.id, f.clase ? `${f.clase}:${f.nombre}` : null])
		);

	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: 'x' });
		await db.insert(s.eventos).values([
			fila(1, { agente: 'artex-pentest/1.0', ruta: '/login' }),
			fila(2, { agente: 'sqlmap/1.8#stable (https://sqlmap.org)' }),
			fila(3, { ruta: '/' }),
			fila(4, 'esto no es json'),
			/* Ya tenía atacante: no se pisa. */
			fila(5, { agente: 'artex-pentest/1.0' }, { atacanteClase: 'ataque', atacante: 'Otro' }),
			/* Recibido después de --hasta: no entra. */
			fila(6, { agente: 'artex-pentest/1.0' }, { recibido: new Date('2090-03-01T00:00:00Z') })
		]);
	});
	afterAll(async () => {
		if (!hayBase) return;
		if (!process.env.CONSERVAR) await limpiar();
		await sql.end();
	});

	it('sin --aplicar solo cuenta: no escribe nada', async () => {
		const r = await rellenarAtacante(sql, {
			aplicar: false,
			hasta: HASTA,
			sensor: SENSOR,
			lote: 2
		});
		expect(r.agentesIa).toEqual({ ARTEX: 1 });
		expect(r.reconocidos).toBe(2);
		expect(r.escritos).toBe(0);
		expect(r.ilegibles).toBe(1);
		expect((await atacantes())[id(1)]).toBeNull();
	});

	it('con --aplicar pone lo de quienEs, por lotes, sin pisar ni salirse de la fecha', async () => {
		const r = await rellenarAtacante(sql, { aplicar: true, hasta: HASTA, sensor: SENSOR, lote: 2 });
		expect(r.escritos).toBe(2);
		const a = await atacantes();
		expect(a[id(1)]).toBe('ia:ARTEX');
		expect(a[id(2)]).toMatch(/^ataque:sqlmap/);
		expect(a[id(3)]).toBeNull();
		expect(a[id(4)]).toBeNull();
		expect(a[id(5)]).toBe('ataque:Otro');
		expect(a[id(6)]).toBeNull();
		/* Repetirlo no hace nada nuevo. */
		expect(
			(await rellenarAtacante(sql, { aplicar: true, hasta: HASTA, sensor: SENSOR })).escritos
		).toBe(0);
	});
});

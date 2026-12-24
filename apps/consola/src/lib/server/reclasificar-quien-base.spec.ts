// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La reclasificación al cambiar las reglas de quienEs (reclasificar-quien.ts) y el filtro
 * «quién ataca» de Events (condicionQuien), contra una base de verdad (DATABASE_URL; si no
 * hay, se salta). Mira todos los eventos desde una fecha: se usa una muy posterior para no
 * tocar los de otras pruebas.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

const hayBase = !!process.env.DATABASE_URL;
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { reclasificarQuien } = hayBase ? await import('./reclasificar-quien') : ({} as never);
const { eventos, eventosPlanos } = hayBase ? await import('./consultas') : ({} as never);
const { eq } = await import('drizzle-orm');

const SENSOR = 'zz-rq-sensor';
const TRAMPA = 'zz-rq-t';
const RECIBIDO = new Date('2091-01-10T00:00:00Z');
const AHORA = new Date('2091-01-15T00:00:00Z').getTime();
const id = (n: number) => `2b0e0000-0000-4000-8ab1-${String(n).padStart(12, '0')}`;

function fila(n: number, detalle: unknown, extra: Record<string, unknown> = {}) {
	return {
		id: id(n),
		sensor: SENSOR,
		linea:
			typeof detalle === 'string' ? detalle : JSON.stringify({ id: id(n), detalle, origen: {} }),
		hash: `zz-rq-${n}`,
		cuando: RECIBIDO,
		trampa: TRAMPA,
		modulo: 'api-docker',
		tipo: 'contenedor',
		accion: 'comando',
		severidad: 'media' as const,
		ip: '203.0.113.21',
		conexionEstablecida: true,
		recibido: RECIBIDO,
		...extra
	};
}

async function limpiar() {
	await db.delete(s.eventos).where(eq(s.eventos.sensor, SENSOR));
	await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
	await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'reclasificar-quien'));
}

async function atacantes() {
	const filas = await db
		.select({ id: s.eventos.id, clase: s.eventos.atacanteClase, nombre: s.eventos.atacante })
		.from(s.eventos)
		.where(eq(s.eventos.sensor, SENSOR));
	return Object.fromEntries(filas.map((f) => [f.id, f.clase ? `${f.clase}:${f.nombre}` : null]));
}

describe.skipIf(!hayBase)('reclasificar al cambiar las reglas de quienEs', () => {
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: `x-${SENSOR}` });
		await db.insert(s.eventos).values([
			/* Los tres rastros reales de api-docker que se guardaron sin reconocer ARTEX. */
			fila(1, { agente: 'Mozilla/5.0 (compatible; artx-census)' }),
			fila(
				2,
				{
					agente: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0 Safari/537.36',
					comando: 'sh -c id; hostname; echo NONCE=artex18088x1880'
				},
				{ atacanteClase: 'navegador', atacante: 'Browser' }
			),
			fila(
				3,
				{ agente: 'curl/8.5.0', contenedor: 'artxprobe000000' },
				{ atacanteClase: 'programa', atacante: 'curl' }
			),
			/* Lo que ya estaba no se rebaja aunque la línea no diga nada. */
			fila(4, { ruta: '/' }, { atacanteClase: 'ia', atacante: 'HexStrike' }),
			fila(5, 'esto no es json'),
			fila(6, { agente: 'curl/8.5.0' }, { atacanteClase: 'programa', atacante: 'curl' }),
			fila(7, { agente: 'GPTBot/1.2' }, { atacanteClase: 'ia', atacante: 'OpenAI GPTBot' }),
			/* Más viejo que la ventana: no se mira. */
			fila(
				8,
				{ agente: 'Mozilla/5.0 (compatible; artx-census)' },
				{ recibido: new Date('2090-11-01T00:00:00Z') }
			)
		]);
	});
	afterAll(async () => {
		if (hayBase && !process.env.CONSERVAR) await limpiar();
	});

	it('pone ARTEX a lo que no se reconocía y no toca lo demás', async () => {
		const r = await reclasificarQuien({ ahora: AHORA, reglas: 900, lote: 2, pausaMs: 0 });
		expect(r).toEqual({ leidos: 7, cambiados: { ARTEX: 3 } });
		const a = await atacantes();
		expect([1, 2, 3].map((n) => a[id(n)])).toEqual(['ia:ARTEX', 'ia:ARTEX', 'ia:ARTEX']);
		expect(a[id(4)]).toBe('ia:HexStrike');
		expect(a[id(5)]).toBeNull();
		expect(a[id(6)]).toBe('programa:curl');
		expect(a[id(8)]).toBeNull();
	});

	it('con las mismas reglas no se repite; con otras, sí', async () => {
		expect(await reclasificarQuien({ ahora: AHORA, reglas: 900, pausaMs: 0 })).toBeNull();
		expect((await reclasificarQuien({ ahora: AHORA, reglas: 901, pausaMs: 0 }))?.leidos).toBe(7);
	});

	it('Events y el CSV filtran por quién ataca: los rastreadores van aparte', async () => {
		const ids = async (quien: 'ia' | 'rastreador' | 'programa') =>
			(await eventos({ trampa: TRAMPA, quien })).map((e) => e.id).toSorted();
		expect(await ids('ia')).toEqual([1, 2, 3, 4].map(id));
		expect(await ids('rastreador')).toEqual([id(7)]);
		expect(await ids('programa')).toEqual([id(6)]);
		const planos = await eventosPlanos({ trampa: TRAMPA, quien: 'ia' });
		expect(planos).toHaveLength(4);
		expect(planos.map((p) => p.atacante).toSorted()).toEqual([
			'ARTEX',
			'ARTEX',
			'ARTEX',
			'HexStrike'
		]);
	});
});

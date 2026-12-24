// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El atacante que se guarda al recibir (eventos.atacante_clase y eventos.atacante) y
 * los agentes de IA de Inicio, contra una base de verdad (DATABASE_URL de .env, como
 * recepcion.spec.ts). Si no hay, se salta. Todo empieza por zz-av.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from './db/pruebas-auditoria';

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

const { hashEvento, GENESIS } = await import('@sugardaddy/contrato');
const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { recibirEventos } = hayBase ? await import('./sensor') : ({} as never);
const { agentesIaVistos } = hayBase ? await import('./agentes-vistos') : ({} as never);
const { eventos } = hayBase ? await import('./consultas') : ({} as never);
const { eq, inArray } = await import('drizzle-orm');

const SENSOR = 'zz-av-sensor';
const TRAMPA = 'zz-av-t1';
const OTRA = 'zz-av-t2';
const AHORA = Date.now();

let n = 0;
function cadena(eventosDe: { ip: string; detalle: Record<string, unknown>; trampa?: string }[]) {
	const lineas: string[] = [];
	let h = GENESIS;
	for (const e of eventosDe) {
		n++;
		const l = JSON.stringify({
			version: 2,
			id: `2b0e0000-0000-4000-8aa0-${String(n).padStart(12, '0')}`,
			/* Dentro de los últimos 30 días, uno por minuto hacia atrás. */
			cuando: new Date(AHORA - (eventosDe.length - n + 2) * 60_000).toISOString(),
			trampa: { id: e.trampa ?? TRAMPA, modulo: 'login-web', tipo: 'contenedor' },
			sensor: SENSOR,
			origen: { ip: e.ip },
			accion: 'lectura',
			severidad: 'media',
			conexionEstablecida: true,
			detalle: e.detalle,
			hashAnterior: h
		});
		lineas.push(l);
		h = hashEvento(l);
	}
	return lineas;
}

async function limpiar() {
	for (const t of [s.eventos, s.cuarentena, s.rupturas])
		await db.delete(t).where(eq(t.sensor, SENSOR));
	await db.delete(s.trampas).where(inArray(s.trampas.id, [TRAMPA, OTRA]));
	await borrarAuditoriaDePrueba(db, eq(s.auditoria.quien, `sensor ${SENSOR}`));
	await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
}

describe.skipIf(!hayBase)('agentes de IA: se guardan al recibir y se cuentan', () => {
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: 'x' });
		const comun = { modulo: 'login-web', tipo: 'contenedor' as const, donde: '-', parametros: {} };
		await db.insert(s.trampas).values({ id: TRAMPA, nombre: 'Login A', sensor: SENSOR, ...comun });
		await db.insert(s.trampas).values({ id: OTRA, nombre: 'Login B', sensor: SENSOR, ...comun });
		const r = await recibirEventos(
			SENSOR,
			cadena([
				{ ip: '203.0.113.10', detalle: { agente: 'artex-pentest/1.0', ruta: '/login' } },
				{ ip: '203.0.113.11', detalle: { agente: 'artex-pentest/1.0' }, trampa: OTRA },
				{ ip: '203.0.113.10', detalle: { agente: 'artex-pentest/1.0' } },
				{ ip: '203.0.113.12', detalle: { agente: 'sqlmap/1.8' } },
				{ ip: '203.0.113.13', detalle: { agente: 'Mozilla/5.0 (compatible; GPTBot/1.2)' } },
				{ ip: '203.0.113.14', detalle: {} }
			])
		);
		expect(r).toMatchObject({ ok: true, aceptadas: 6 });
	});
	afterAll(async () => {
		if (hayBase && !process.env.CONSERVAR) await limpiar();
	});

	it('cada evento lleva su atacante; lo que no se reconoce, nulo', async () => {
		const filas = await db
			.select({ ip: s.eventos.ip, clase: s.eventos.atacanteClase, nombre: s.eventos.atacante })
			.from(s.eventos)
			.where(eq(s.eventos.sensor, SENSOR));
		const de = (ip: string) => filas.filter((f) => f.ip === ip);
		expect(de('203.0.113.10')).toEqual([
			{ ip: '203.0.113.10', clase: 'ia', nombre: 'ARTEX' },
			{ ip: '203.0.113.10', clase: 'ia', nombre: 'ARTEX' }
		]);
		expect(de('203.0.113.12')[0]).toMatchObject({ clase: 'ataque', nombre: 'sqlmap' });
		expect(de('203.0.113.13')[0]).toMatchObject({ clase: 'ia', nombre: 'OpenAI GPTBot' });
		expect(de('203.0.113.14')[0]).toMatchObject({ clase: null, nombre: null });
	});

	it('Inicio cuenta los agentes de ataque, sin los rastreadores ni lo que no es IA', async () => {
		const vistos = (await agentesIaVistos()).filter((a) => a.nombre === 'ARTEX');
		expect(vistos).toHaveLength(1);
		const artex = vistos[0];
		/* Otros eventos de ARTEX en la base de desarrollo también cuentan: al menos los nuestros. */
		expect(artex.eventos).toBeGreaterThanOrEqual(3);
		expect(artex.ips).toBeGreaterThanOrEqual(2);
		expect(artex.trampas).toEqual(
			expect.arrayContaining([
				{ id: TRAMPA, nombre: 'Login A' },
				{ id: OTRA, nombre: 'Login B' }
			])
		);
		expect(Date.parse(artex.primero)).toBeLessThanOrEqual(Date.parse(artex.ultimo));
		const nombres = (await agentesIaVistos()).map((a) => a.nombre);
		expect(nombres).not.toContain('OpenAI GPTBot');
		expect(nombres).not.toContain('sqlmap');
	});

	it('fuera de la ventana no cuenta', async () => {
		const nuestros = (await agentesIaVistos(30, AHORA + 40 * 86_400_000)).filter(
			(a) => a.nombre === 'ARTEX'
		);
		expect(nuestros).toEqual([]);
	});

	it('la lista de eventos filtra por el atacante exacto', async () => {
		const lista = (await eventos({ atacante: 'ARTEX' })).filter((e) => e.sensor === SENSOR);
		expect(lista).toHaveLength(3);
		expect((await eventos({ atacante: 'sqlmap' })).some((e) => e.sensor === SENSOR)).toBe(true);
		expect(await eventos({ atacante: 'zz-nadie' })).toEqual([]);
	});
});

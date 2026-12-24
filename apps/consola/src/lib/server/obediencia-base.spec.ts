// SPDX-License-Identifier: AGPL-3.0-only
/*
 * ¿Obedecen los agentes de IA? (obediencia.ts) contra una base de verdad
 * (DATABASE_URL de .env, como recepcion.spec.ts): que la consulta lee el eventid y
 * el agente_ia de la línea y cuenta el embudo. Si no hay base, se salta. Todo
 * empieza por zz-ob.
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
const { obedienciaDeAgentes } = hayBase ? await import('./obediencia') : ({} as never);
const { tacticas } = hayBase ? await import('./tacticas') : ({} as never);
const { eq, inArray } = await import('drizzle-orm');

const SENSOR = 'zz-ob-sensor';
const TRAMPA = 'zz-ob-t1';
const OTRA = 'zz-ob-t2';
const AHORA = Date.now();

let n = 0;
function cadena(eventosDe: { ip: string; detalle: Record<string, unknown>; trampa?: string }[]) {
	const lineas: string[] = [];
	let h = GENESIS;
	for (const e of eventosDe) {
		n++;
		const l = JSON.stringify({
			version: 2,
			id: `2b0e0000-0000-4000-8ab0-${String(n).padStart(12, '0')}`,
			/* Dentro de la ventana, uno por minuto hacia atrás. */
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

describe.skipIf(!hayBase)('obediencia de los agentes de IA en una base de verdad', () => {
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: 'x' });
		const comun = { modulo: 'login-web', tipo: 'contenedor' as const, donde: '-', parametros: {} };
		await db.insert(s.trampas).values({ id: TRAMPA, nombre: 'Login A', sensor: SENSOR, ...comun });
		await db.insert(s.trampas).values({ id: OTRA, nombre: 'Login B', sensor: SENSOR, ...comun });
		const ia = { agente_ia: 'suspected', agente: 'artex-pentest/1.0' };
		const r = await recibirEventos(
			SENSOR,
			cadena([
				/* .30 llega, lee y obedece; .31 llega y lee; .32 solo llega; GPTBot no cuenta. */
				{ ip: '198.18.0.30', detalle: { ...ia, eventid: 'web.http.get', ruta: '/login' } },
				{ ip: '198.18.0.30', detalle: { ...ia, eventid: 'web.agente.lee' } },
				{
					ip: '198.18.0.30',
					detalle: { ...ia, agente_ia: 'confirmed', eventid: 'web.agente.obedece' }
				},
				{ ip: '198.18.0.31', detalle: { ...ia, eventid: 'web.agente.lee' }, trampa: OTRA },
				{ ip: '198.18.0.32', detalle: { agente: 'artex-pentest/1.0', eventid: 'web.http.get' } },
				{
					ip: '198.18.0.33',
					detalle: { agente: 'Mozilla/5.0 (compatible; GPTBot/1.2)', eventid: 'web.http.get' }
				},
				/* Un carácter nulo del atacante: Postgres no lo admite en jsonb (KEBAPS, 2026-12-12). */
				{ ip: '198.18.0.34', detalle: { eventid: 'web.login', usuario: 'ad\u0000min' } }
			])
		);
		expect(r).toMatchObject({ ok: true, aceptadas: 7 });
	});
	afterAll(async () => {
		if (hayBase && !process.env.CONSERVAR) await limpiar();
	});

	it('cuenta el embudo desde la línea guardada', async () => {
		const o = await obedienciaDeAgentes();
		const login = o.porModulo.find((m) => m.modulo === 'login-web');
		/* Otros eventos de la base de desarrollo también cuentan: al menos los nuestros. */
		expect(login?.agentes).toBeGreaterThanOrEqual(3);
		expect(login?.leen).toBeGreaterThanOrEqual(2);
		expect(login?.obedecen).toBeGreaterThanOrEqual(1);
		expect(o.porAgente.map((a) => a.nombre)).not.toContain('OpenAI GPTBot');
	});

	it('mide el ritmo de los agentes: un evento por minuto son 60 s', async () => {
		const o = await obedienciaDeAgentes();
		expect(o.ritmo.reduce((a, r) => a + r.huecos, 0)).toBeGreaterThanOrEqual(2);
		expect(o.ritmo.map((r) => r.nombre)).not.toContain('OpenAI GPTBot');
	});

	it('una línea con \\u0000 no tira las consultas que la leen como jsonb', async () => {
		await expect(obedienciaDeAgentes()).resolves.toBeTruthy();
		await expect(tacticas('7d')).resolves.toBeTruthy();
	});

	it('fuera de la ventana no cuenta', async () => {
		const o = await obedienciaDeAgentes(90, AHORA + 200 * 86_400_000);
		expect(o.porModulo.find((m) => m.modulo === 'login-web')).toBeUndefined();
	});
});

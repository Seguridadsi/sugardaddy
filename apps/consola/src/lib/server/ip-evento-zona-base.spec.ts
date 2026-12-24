// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Tanda 16: la IPv4 mapeada en hexadecimal (`::ffff:0102:0304`) se guarda como 1.2.3.4 (antes
 * quedaba `::ffff:102:304` y no casaba con la IPv4 en búsquedas ni cruces). Una zona
 * (`fe80::1%eth0`) no pasa el contrato del evento: la línea va a la cuarentena con su motivo, sin
 * excepción ni «could not be processed». Contra una base de verdad (DATABASE_URL); si no hay, se
 * salta.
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
	hayBase = !!process.env.DATABASE_URL;
}
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));
const P = 'zz-ipzona';
const SENSOR = `${P}-sensor`;
const DESTINO = `${P}-nodo`;
const TRAMPA = `${P}-trampa`;

describe.skipIf(!hayBase)(
	'una IP de origen con zona o mapeada en hex no pierde el evento',
	async () => {
		const { db, schema: s } = await import('./db');
		const { eq, like } = await import('drizzle-orm');
		const { GENESIS, hashEvento } = await import('@sugardaddy/contrato');
		const { recibirEventos } = await import('./sensor');

		const limpiar = async () => {
			for (const t of [s.eventos, s.cuarentena, s.rupturas])
				await db.delete(t).where(like(t.sensor, `${P}%`));
			await db.delete(s.trampas).where(like(s.trampas.id, `${P}%`));
			await db.delete(s.destinos).where(like(s.destinos.id, `${P}%`));
			await db.delete(s.sensores).where(like(s.sensores.id, `${P}%`));
		};
		beforeAll(async () => {
			await limpiar();
			await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: `x-${SENSOR}` });
			await db
				.insert(s.destinos)
				.values({ id: DESTINO, nombre: 'Nodo', tipo: 'maquina', sensor: SENSOR });
			await db.insert(s.trampas).values({
				id: TRAMPA,
				nombre: 'Trampa',
				modulo: 'cowrie',
				tipo: 'contenedor',
				sensor: SENSOR,
				destino: DESTINO,
				donde: ':22',
				colocacion: 'comprobada',
				comprobada: new Date()
			});
		});
		afterAll(async () => {
			if (!process.env.CONSERVAR) await limpiar();
		});

		let n = 0;
		const linea = (anterior: string, ip: string) =>
			JSON.stringify({
				version: 2,
				id: `a1a1a1a1-0000-4000-8000-${String(++n).padStart(12, '0')}`,
				cuando: new Date(Date.UTC(2026, 11, 5, 9, 0, n)).toISOString(),
				trampa: { id: TRAMPA, modulo: 'cowrie', tipo: 'contenedor' },
				sensor: SENSOR,
				origen: { ip },
				accion: 'conexion',
				severidad: 'media',
				conexionEstablecida: true,
				hashAnterior: anterior
			});

		it('la hex mapeada se guarda como IPv4 y una zona va a la cuarentena por el contrato', async () => {
			const casos: [string, string | null][] = [
				['::ffff:0102:0304', '1.2.3.4'],
				['2001:DB8:0:0::A', '2001:db8::a'],
				['fe80::1%eth0', null]
			];
			let prev = GENESIS;
			const lineas = casos.map(([ip]) => {
				const l = linea(prev, ip);
				prev = hashEvento(l);
				return l;
			});
			const r = await recibirEventos(SENSOR, lineas);
			expect(r).toMatchObject({ ok: true, aceptadas: 3 });
			const cuarentena = await db
				.select()
				.from(s.cuarentena)
				.where(eq(s.cuarentena.sensor, SENSOR));
			expect(cuarentena).toHaveLength(1);
			expect(cuarentena[0].motivo).toMatch(/^does not meet the contract: /);
			for (const [i, [, esperada]] of casos.entries()) {
				const [ev] = await db
					.select()
					.from(s.eventos)
					.where(eq(s.eventos.id, JSON.parse(lineas[i]).id));
				if (esperada === null) expect(ev).toBeUndefined();
				else expect(ev?.ip).toBe(esperada);
			}
		});
	}
);

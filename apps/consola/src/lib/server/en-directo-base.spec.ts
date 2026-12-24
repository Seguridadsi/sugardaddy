// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La vista Live (en-directo.ts) contra una base de verdad: lo último (sin el canario), lo
 * que entra después sin repetir (también lo que llega con la misma hora de llegada), y las cifras de la última hora sin pruebas ni escáneres. DATABASE_URL
 * del entorno; si no hay, se salta. Prefijo zz-live.
 */
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const P = 'zz-live';
const SENSOR = `${P}-sensor`;

describe.skipIf(!process.env.DATABASE_URL)('vista Live', async () => {
	const { db, schema: s } = await import('./db');
	const { eq } = await import('drizzle-orm');
	const live = await import('./en-directo');

	/* Una hora por delante: ningún evento de otra prueba llega después. */
	const recibido = new Date(Date.now() + 3_600_000);
	const evento = (n: number, cambios: Partial<typeof s.eventos.$inferInsert> = {}) => {
		const id = randomUUID();
		return {
			id,
			sensor: SENSOR,
			linea: '{}',
			hash: `${P}-${id}`,
			cuando: new Date(),
			trampa: `${P}-trampa`,
			modulo: 'ssh',
			tipo: 'ssh',
			accion: `a${n}`,
			severidad: 'alta' as const,
			ip: '45.155.205.77',
			usuario: null,
			conexionEstablecida: true,
			contrasena: null,
			recibido,
			...cambios
		};
	};
	const limpiar = async () => {
		await db.delete(s.eventos).where(eq(s.eventos.sensor, SENSOR));
		await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
	};

	beforeAll(async () => {
		await limpiar();
		/* Un sensor de red interna que sabe por dónde sale a internet (4c). */
		await db.insert(s.sensores).values({
			id: SENSOR,
			nombre: SENSOR,
			claveHash: 'x',
			direccion: '10.0.0.5',
			capacidades: {
				cuando: new Date().toISOString(),
				hechos: { 'red.ipPublica': { valor: '8.8.8.8' } }
			} as never
		});
		await db
			.insert(s.eventos)
			.values([
				evento(1),
				evento(2, { severidad: 'critica' }),
				evento(3, { escaner: 'shodan' }),
				evento(4, { prueba: true }),
				evento(5, { prueba: true, canario: true })
			]);
	});
	afterAll(limpiar);

	it('lo último sin el canario; después, solo lo nuevo, también lo que llega con la misma hora', async () => {
		const ultimos = await live.ultimosEventos(4);
		expect(ultimos).toHaveLength(4);
		expect(ultimos.every((e) => e.accion !== 'a5')).toBe(true);
		expect(ultimos[0].red).toBe('45.155.205.0/24');

		const seguir = live.seguidor(recibido.getTime());
		/* La primera vuelta relee el margen: los cuatro de antes, en orden de llegada. */
		const primera = await seguir.siguientes();
		expect(primera.map((e) => e.id).sort()).toEqual(ultimos.map((e) => e.id).sort());
		expect(seguir.hasta).toBe(recibido.getTime());
		expect(await seguir.siguientes()).toEqual([]);

		/* Uno guardado por una transacción que empezó a la vez y terminó después. */
		const tarde = evento(6);
		await db.insert(s.eventos).values(tarde);
		expect((await seguir.siguientes()).map((e) => e.id)).toEqual([tarde.id]);
		expect(await seguir.siguientes()).toEqual([]);
	});

	it('las cifras de la última hora no cuentan pruebas ni escáneres', async () => {
		const r = await live.resumenEnDirecto();
		expect(r.eventos).toBe(3);
		expect(r.criticos).toBeGreaterThanOrEqual(1);
		/* Tres de los nuestros (1, 2 y 6) de una sola IP; el país depende de la base de DB-IP. */
		expect(r.ips).toBeGreaterThanOrEqual(1);
		/* Las barras: nuestra trampa con los tres eventos, y por tipo de evento (la acción), uno de cada. */
		expect(r.porTrampa.find((t) => t.nombre === `${P}-trampa`)?.eventos).toBe(3);
		for (const accion of ['a1', 'a2', 'a6'])
			expect(r.porTipo.find((t) => t.nombre === accion)?.eventos).toBe(1);
		expect(r.porTipo.find((t) => t.nombre === 'ssh')).toBeUndefined();
	});

	it('el país del sensor sale de su IP pública aunque esté en una red interna', async () => {
		const { geo } = await import('./geo');
		const pais = geo('8.8.8.8')?.pais ?? null;
		const [u] = await live.ultimosEventos(1);
		expect(u.paisSensor).toBe(pais);
		if (pais && geo('45.155.205.77')?.pais) {
			const r = await live.resumenEnDirecto();
			const f = r.flujos.find((x) => x.sensor === pais);
			expect(f?.severidad).toBe('critica');
		}
	});
});

describe('red y marca', async () => {
	const live = await import('./en-directo');
	it('/24 en IPv4, /48 en IPv6, nada en lo demás', () => {
		expect(live.redDe('1.2.3.4')).toBe('1.2.3.0/24');
		expect(live.redDe('2001:db8:abcd:12::1')).toBe('2001:db8:abcd::/48');
		expect(live.redDe('2001:db8::1')).toBe('2001:db8:0::/48');
		expect(live.redDe(null)).toBeNull();
		expect(live.redDe('x')).toBeNull();
	});
	it('la marca de la URL se valida', () => {
		expect(live.desdeDe('1796832318106')).toBe(1796832318106);
		expect(live.desdeDe('0')).toBeNull();
		expect(live.desdeDe('12a')).toBeNull();
		expect(live.desdeDe("1' or 1=1")).toBeNull();
		expect(live.desdeDe(null)).toBeNull();
	});
});

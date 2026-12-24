// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que sube el nodo como «posible exploit nuevo» (fichas-productos.ts, sondeosPendientes),
 * contra una base de verdad (DATABASE_URL; si no hay, se salta): solo las trampas que imitan
 * un producto, solo sondeos y datos, sin pruebas, agrupado por la forma de la ruta y desde
 * la última marca.
 */
import { randomUUID } from 'node:crypto';
import { afterAll, describe, expect, it, vi } from 'vitest';

const hayBase = !!process.env.DATABASE_URL;
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { sondeosPendientes, marcarSondeos } = hayBase
	? await import('./fichas-productos')
	: ({} as never);
const { eq, like } = await import('drizzle-orm');

const P = 'zz-sondeos';

async function limpiar() {
	await db.delete(s.eventos).where(like(s.eventos.trampa, `${P}%`));
	await db.delete(s.trampas).where(like(s.trampas.id, `${P}%`));
	await db.delete(s.sensores).where(eq(s.sensores.id, `${P}-sensor`));
	await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'sondeos-producto-marca'));
}

describe.skipIf(!hayBase)('sondeos de las trampas que imitan un producto', () => {
	afterAll(async () => {
		if (hayBase) await limpiar();
	});

	it('sin trampas que imiten un producto, la marca avanza igual (no se queda en 1970)', async () => {
		await limpiar();
		const hayOtras = await db
			.select({ id: s.trampas.id })
			.from(s.trampas)
			.where(eq(s.trampas.modulo, 'servicio-a-medida'));
		if (hayOtras.length) return;
		const a = await sondeosPendientes();
		expect(a.sondeos).toEqual([]);
		expect(Date.now() - new Date(a.hasta).getTime()).toBeLessThan(10 * 60_000);
	});

	it('agrupa lo que su ficha no conocía y avanza la marca', async () => {
		await limpiar();
		await db
			.insert(s.sensores)
			.values({ id: `${P}-sensor`, nombre: 'sensor', claveHash: 'x' } as never);
		const trampa = (id: string, parametros: Record<string, unknown>) => ({
			id: `${P}-${id}`,
			nombre: id,
			modulo: 'servicio-a-medida',
			tipo: 'contenedor' as const,
			sensor: `${P}-sensor`,
			donde: 'x',
			parametros
		});
		await db
			.insert(s.trampas)
			.values([
				trampa('vpn', { producto: 'acme-vpn', ficha: '{}' }),
				trampa('web', { producto: '' })
			]);
		let n = 0;
		const evento = (t: string, eventid: string, ruta: string, ip: string, prueba = false) => {
			const linea = JSON.stringify({ detalle: { eventid, metodo: 'GET', ruta } });
			return {
				id: randomUUID(),
				sensor: `${P}-sensor`,
				linea,
				hash: `${P}${n++}`,
				cuando: new Date(),
				/* Más viejo que el margen: lo de los últimos minutos entra la próxima vez. */
				recibido: new Date(Date.now() - 10 * 60_000),
				trampa: `${P}-${t}`,
				modulo: 'servicio-a-medida',
				tipo: 'red',
				accion: 'conexion',
				severidad: 'baja' as const,
				ip,
				conexionEstablecida: true,
				prueba
			};
		};
		await db
			.insert(s.eventos)
			.values([
				evento('vpn', 'medida.sondeo', '/api/new?cmd=id&x=1', '203.0.113.1'),
				evento('vpn', 'medida.sondeo', '/api/new?x=2&cmd=ls', '203.0.113.2'),
				evento('vpn', 'medida.datos', '/api/new?cmd=a', '203.0.113.2'),
				evento('vpn', 'medida.cve', '/known', '203.0.113.3'),
				evento('vpn', 'medida.sondeo', '/prueba', '203.0.113.4', true),
				evento('web', 'medida.sondeo', '/nada', '203.0.113.5')
			]);
		const a = await sondeosPendientes();
		const mios = a.sondeos.filter((x) => x.producto === 'acme-vpn');
		expect(mios).toEqual([
			{ producto: 'acme-vpn', metodo: 'GET', ruta: '/api/new?cmd&x', ips: 2, veces: 2 },
			{ producto: 'acme-vpn', metodo: 'GET', ruta: '/api/new?cmd', ips: 1, veces: 1 }
		]);
		await marcarSondeos(a.hasta);
		expect((await sondeosPendientes()).sondeos.filter((x) => x.producto === 'acme-vpn')).toEqual(
			[]
		);
	});
});

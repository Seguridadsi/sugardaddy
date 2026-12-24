// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El detalle de los eventos que sube el nodo (detalle-compartido.ts) contra una base de
 * verdad: qué sale y qué no, la marca por (recibido, id) cuando muchos eventos comparten la
 * hora de su entrega, y el rechazo del panel apuntado una sola vez. DATABASE_URL del entorno;
 * si no hay, se salta. Prefijo zz-dc.
 */
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from './db/pruebas-auditoria';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const P = 'zz-dc';
const SENSOR = `${P}-sensor`;

describe.skipIf(!process.env.DATABASE_URL)('detalle compartido con el panel', async () => {
	const { db, schema: s } = await import('./db');
	const { eq, inArray, like } = await import('drizzle-orm');
	const dc = await import('./detalle-compartido');

	/* Todos con la misma hora de llegada, una hora por delante: ninguno de otra prueba la comparte. */
	const recibido = new Date(Date.now() + 3_600_000);
	const ids: Record<string, string> = {};
	const evento = (nombre: string, cambios: Partial<typeof s.eventos.$inferInsert> = {}) => {
		const id = randomUUID();
		ids[nombre] = id;
		return {
			id,
			sensor: SENSOR,
			linea: JSON.stringify({
				eventid: 'api.peticion',
				detalle: {
					ruta: `/${nombre}`,
					user_agent: 'curl/8.0',
					password: 'P*****d1',
					api_key: 'sk-proj-ABCDEFGHIJKLMNOP1234'
				}
			}),
			hash: `${P}-${id}`,
			cuando: new Date(),
			trampa: `${P}-trampa`,
			modulo: 'api-ia',
			tipo: 'http',
			accion: 'peticion',
			severidad: 'media' as const,
			ip: '45.155.205.77',
			usuario: 'admin',
			conexionEstablecida: true,
			contrasena: null,
			credencial: 'sobre-cifrado-que-no-sale',
			contrasenaMascara: 'P*****d1',
			recibido,
			...cambios
		};
	};

	const limpiar = async () => {
		await db.delete(s.eventos).where(eq(s.eventos.sensor, SENSOR));
		await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, ['detalle', 'detalle-rechazado']));
	};

	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: 'x' });
		await db
			.insert(s.eventos)
			.values([
				evento('a'),
				evento('b'),
				evento('escaner', { escaner: 'shodan' }),
				evento('baliza', { accion: 'baliza' }),
				evento('prueba', { prueba: true }),
				evento('canario', { prueba: true, canario: true }),
				evento('privada', { ip: '10.0.0.7' }),
				evento('sin-ip', { ip: null }),
				evento('c')
			]);
		await dc.marcarDetalle({
			hasta: new Date(recibido.getTime() - 1).toISOString(),
			id: dc.UUID_MAXIMO
		});
	});
	afterAll(async () => {
		await limpiar();
		await borrarAuditoriaDePrueba(db, like(s.auditoria.accion, 'full event detail%'));
	});

	it('sube lo que vale, por tandas, sin saltarse los que comparten hora', async () => {
		const vistos: string[] = [];
		let vueltas = 0;
		for (; vueltas < 10; vueltas++) {
			const { eventos, hasta } = await dc.detallePendiente(3);
			for (const e of eventos) {
				vistos.push(e.id);
				/* Nunca la contraseña ni el sobre: la máscara y la línea tapada. */
				expect(JSON.stringify(e)).not.toContain('sobre-cifrado-que-no-sale');
				expect(JSON.stringify(e)).not.toContain('ABCDEFGHIJKLMNOP');
				expect(e.contrasenaMascara).toBe('P*****d1');
				expect((e.linea!.detalle as Record<string, string>).api_key).toBe(
					'sk-p****************1234'
				);
			}
			const antes = await dc.marcaDetalle();
			await dc.marcarDetalle(hasta);
			if (antes.hasta === hasta.hasta && antes.id === hasta.id) break;
		}
		expect(vueltas).toBeGreaterThan(1);
		expect(new Set(vistos)).toEqual(new Set([ids.a, ids.b, ids.c, ids.escaner]));
		expect(vistos).toHaveLength(4);
	});

	it('el rechazo del panel se apunta una sola vez, y otra vez tras aceptarse', async () => {
		const cuantas = async () =>
			(
				await db
					.select()
					.from(s.auditoria)
					.where(eq(s.auditoria.accion, 'full event detail not accepted by Central'))
			).length;
		const antes = await cuantas();
		await dc.detalleRechazado();
		await dc.detalleRechazado();
		expect(await cuantas()).toBe(antes + 1);
		await dc.detalleAceptado();
		await dc.detalleRechazado();
		expect(await cuantas()).toBe(antes + 2);
	});
});

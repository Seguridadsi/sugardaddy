// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El paquete de diagnóstico contra Postgres (diagnostico.ts): con una base que tiene
 * eventos de un atacante, credenciales capturadas, trampas con parámetros secretos y
 * salidas con secretos cifrados, el fichero lleva el estado y NADA de eso; y cada
 * descarga queda en la auditoría con el SHA-256 del fichero. DATABASE_URL (del entorno
 * o de .env); si no hay, se salta. Todo lleva el prefijo zz-dg.
 */
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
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
const dg = hayBase ? await import('./diagnostico') : ({} as never);
const { eq, like, inArray } = await import('drizzle-orm');

const S1 = 'zz-dg-s1';
const T1 = 'zz-dg-t1';
const R1 = 'zz-dg-r1';
const EV = 'eeeeeeee-0000-4000-8000-d91a00000001';
const ATACANTE = '198.51.100.23';
const SECRETO_PARAM = 'zz-dg-parametro-secreto';
const SECRETO_SALIDA = 'zz-dg-secreto-de-salida';
const CAPTURADA = 'zz-dg-contrasena-capturada';
const HASH_SENSOR = 'zz-dg-hash-del-token-del-sensor';

async function limpiar() {
	await db.delete(s.ejecuciones).where(eq(s.ejecuciones.regla, R1));
	await db.delete(s.eventos).where(like(s.eventos.hash, 'zz-dg-%'));
	await db.delete(s.reglas).where(eq(s.reglas.id, R1));
	await db.delete(s.saludMuestras).where(eq(s.saludMuestras.sensor, S1));
	await db.delete(s.trampas).where(eq(s.trampas.id, T1));
	await db.delete(s.sensores).where(inArray(s.sensores.id, [S1]));
	await db.delete(s.salidas).where(like(s.salidas.nombre, 'zz-dg-%'));
	await db.delete(s.avisosSalud).where(like(s.avisosSalud.clave, '%zz-dg-%'));
	await db
		.delete(s.auditoria)
		.where(like(s.auditoria.quien, 'zz-dg-%'))
		.catch(() => undefined);
}

describe.skipIf(!hayBase)('paquete de diagnóstico (Postgres)', () => {
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({
			id: S1,
			nombre: 'Sede zz-dg',
			claveHash: HASH_SENSOR,
			ultimoLatido: new Date(),
			direccion: '10.20.30.40',
			remoto: true,
			version: '0.33.17'
		});
		await db.insert(s.trampas).values({
			id: T1,
			nombre: 'SSH zz-dg',
			sensor: S1,
			modulo: 'cowrie',
			tipo: 'contenedor',
			donde: 'host interno 10.20.30.41',
			parametros: { password: SECRETO_PARAM }
		});
		await db.insert(s.eventos).values({
			id: EV,
			sensor: S1,
			linea: `login ${ATACANTE} ${CAPTURADA}`,
			hash: 'zz-dg-ev-1',
			cuando: new Date(),
			recibido: new Date(),
			trampa: T1,
			modulo: 'cowrie',
			tipo: 'contenedor',
			accion: 'conexion',
			severidad: 'alta',
			ip: ATACANTE,
			conexionEstablecida: true
		} as typeof s.eventos.$inferInsert);
		await db.insert(s.reglas).values({
			id: R1,
			nombre: 'zz-dg regla',
			severidadMinima: 'baja',
			respuestas: []
		});
		await db.insert(s.ejecuciones).values({
			evento: EV,
			regla: R1,
			respuesta: 'bloquear-ip',
			modo: 'automatica',
			objetivo: ATACANTE,
			estado: 'fallida',
			motivo: `the firewall rejected ${ATACANTE}`
		});
		await db.insert(s.salidas).values({
			tipo: 'webhook',
			nombre: 'zz-dg-salida',
			configuracion: { url: 'https://siem.cliente.example/hook' },
			secretosCifrados: SECRETO_SALIDA,
			reglas: {} as never,
			ultimoError: `POST https://siem.cliente.example/hook -> 502 from ${ATACANTE}`,
			ultimoErrorCuando: new Date(),
			fallosSeguidos: 2
		});
	});

	afterAll(async () => {
		await limpiar();
	});

	it('lleva el estado y nada de lo sensible', async () => {
		const { cuerpo } = await dg.generarDiagnostico('zz-dg-admin@example.test');
		const d = JSON.parse(cuerpo);
		expect(d.sensors.map((x: { id: string }) => x.id)).toContain(S1);
		expect(d.decoys.map((x: { id: string }) => x.id)).toContain(T1);
		expect(d.orders.responses.some((r: { response: string }) => r.response === 'bloquear-ip')).toBe(
			true
		);
		expect(d.errors.length).toBeGreaterThanOrEqual(2);
		for (const x of [
			ATACANTE,
			CAPTURADA,
			SECRETO_PARAM,
			SECRETO_SALIDA,
			HASH_SENSOR,
			'10.20.30.40',
			'10.20.30.41',
			'siem.cliente.example',
			'Sede zz-dg',
			'SSH zz-dg',
			'zz-dg regla',
			EV
		])
			expect(cuerpo, x).not.toContain(x);
	});

	it('cada descarga queda en la auditoría con el hash del fichero', async () => {
		const { cuerpo, sha256 } = await dg.generarDiagnostico('zz-dg-admin@example.test');
		expect(sha256).toBe(createHash('sha256').update(cuerpo).digest('hex'));
		const h = await dg.historialDiagnosticos(5);
		const mia = h.find((x) => x.detalle.sha256 === sha256);
		expect(mia?.quien).toBe('zz-dg-admin@example.test');
		expect(mia?.detalle.bytes).toBe(Buffer.byteLength(cuerpo));
	});
});

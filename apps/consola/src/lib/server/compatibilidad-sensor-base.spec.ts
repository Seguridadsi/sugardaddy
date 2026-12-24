// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El hecho sensor.compatibilidad que manda el sensor (sensor/internal/consola/compatibilidad.go)
 * llega por la ruta de verdad (/api/sensor/estado), se guarda con el resto de hechos en
 * sensores.capacidades (sin columna nueva) y la lista de Sensors lo enseña. Contra una base de
 * datos de verdad (DATABASE_URL de .env); si no hay, se salta.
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

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { crearSensor, sensores } = hayBase ? await import('./gestion') : ({} as never);
const rutaEstado = hayBase ? await import('../../routes/api/sensor/estado/+server') : null;
const { eq, like } = await import('drizzle-orm');

const QUIEN = 'zz-prueba-compat';
const ID = 'zz-compat-1';
let token = '';

const estado = (hechos: unknown) =>
	rutaEstado!.POST({
		request: new Request('http://consola/api/sensor/estado', {
			method: 'POST',
			headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
			body: JSON.stringify({ trampas: [], hechos })
		})
	} as never);

const suyo = async () => (await sensores()).find((x: { id: string }) => x.id === ID)!;

describe.skipIf(!hayBase)('sensor.compatibilidad en la consola', () => {
	beforeAll(async () => {
		await db.delete(s.sensores).where(like(s.sensores.id, 'zz-compat%'));
		await db.delete(s.destinos).where(like(s.destinos.id, 'zz-compat%'));
		token = (await crearSensor(QUIEN, { id: ID, nombre: 'Sensor compat', red: null, vlan: null }))!;
	});
	afterAll(async () => {
		await db.delete(s.destinos).where(like(s.destinos.id, 'zz-compat%'));
		await db.delete(s.sensores).where(like(s.sensores.id, 'zz-compat%'));
		await borrarAuditoriaDePrueba(db, eq(s.auditoria.quien, QUIEN));
	});

	it('sin el hecho, la ficha no avisa de nada', async () => {
		expect((await estado({ 'proxy.presente': { valor: false } })).status).toBe(200);
		expect((await suyo()).compatibilidad).toBeNull();
	});

	it('con el hecho (versión por debajo de la mínima), se guarda con los hechos y la ficha lo enseña', async () => {
		const r = await estado({
			'proxy.presente': { valor: false },
			'sensor.compatibilidad': { valor: false, motivo: 'compat.below-minimum' }
		});
		expect(r.status).toBe(200);
		const fila = (await db.select().from(s.sensores).where(eq(s.sensores.id, ID)))[0];
		expect(fila.capacidades?.hechos['sensor.compatibilidad']).toEqual({
			valor: false,
			motivo: 'compat.below-minimum'
		});
		const c = (await suyo()).compatibilidad;
		expect(c?.motivo).toBe('compat.below-minimum');
		expect(c?.titulo).toContain('below the minimum version');
		expect(c?.detalle).toContain('keeps working and sending events');
	});

	it('protocolo distinto y un motivo que la consola no conoce', async () => {
		await estado({ 'sensor.compatibilidad': { valor: false, motivo: 'compat.protocol-differs' } });
		expect((await suyo()).compatibilidad?.titulo).toContain('different protocol');
		await estado({
			'sensor.compatibilidad': { valor: false, motivo: 'compat.nuevo-de-otra-version' }
		});
		expect((await suyo()).compatibilidad?.titulo).toContain('may not be compatible');
	});

	it('cuando el sensor deja de contarlo (ya encaja), el aviso desaparece a la vez', async () => {
		await estado({ 'proxy.presente': { valor: false } });
		expect((await suyo()).compatibilidad).toBeNull();
	});

	it('un sensor retirado no enseña el aviso', async () => {
		await estado({ 'sensor.compatibilidad': { valor: false, motivo: 'compat.below-minimum' } });
		expect((await suyo()).compatibilidad).not.toBeNull();
		await db.update(s.sensores).set({ retirado: new Date() }).where(eq(s.sensores.id, ID));
		expect((await suyo()).compatibilidad).toBeNull();
	});
});

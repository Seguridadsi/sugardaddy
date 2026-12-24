// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las tácticas (tacticas.ts): el flujo es puro; la matriz, contra una base de verdad
 * (DATABASE_URL; si no hay, se salta). Prefijo zz-tac.
 */
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

describe('flujo', async () => {
	const { flujo } = await import('./tacticas');
	it('suma por columnas vecinas y junta lo pequeño en Other', () => {
		const filas = Array.from({ length: 8 }, (_, i) => ({
			pais: `P${i}`,
			trampa: 'web',
			tipo: 'http',
			fase: 'recon' as const,
			n: 10 - i
		}));
		const f = flujo(filas);
		const paises = f.nodos.filter((n) => n.columna === 0);
		expect(paises).toHaveLength(7);
		expect(paises.find((n) => n.nombre === 'Other')?.eventos).toBe(3 + 4);
		expect(f.nodos.find((n) => n.columna === 3)?.nombre).toBe('Reconnaissance');
		const total = filas.reduce((a, x) => a + x.n, 0);
		const aTrampa = f.enlaces.filter((l) => l.a === '1:web').reduce((a, l) => a + l.eventos, 0);
		expect(aTrampa).toBe(total);
	});
});

const P = 'zz-tac';
const SENSOR = `${P}-sensor`;

describe.skipIf(!process.env.DATABASE_URL)('matriz de tácticas', async () => {
	const { db, schema: s } = await import('./db');
	const { eq } = await import('drizzle-orm');
	const { tacticas } = await import('./tacticas');
	const evento = (ip: string, detalle: Record<string, string>, cambios = {}) => {
		const id = randomUUID();
		return {
			id,
			sensor: SENSOR,
			linea: JSON.stringify({ detalle }),
			hash: `${P}-${id}`,
			cuando: new Date(),
			trampa: `${P}-trampa`,
			modulo: 'cowrie',
			tipo: 'ssh',
			accion: 'comando',
			severidad: 'alta' as const,
			ip,
			usuario: null,
			conexionEstablecida: true,
			contrasena: null,
			...cambios
		};
	};
	const limpiar = async () => {
		await db.delete(s.eventos).where(eq(s.eventos.sensor, SENSOR));
		await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
	};
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: 'x' });
		await db
			.insert(s.eventos)
			.values([
				evento('203.0.113.10', { eventid: 'cowrie.login.success' }),
				evento('203.0.113.10', { eventid: 'cowrie.sugardaddy.escalada' }),
				evento('203.0.113.11', { eventid: 'cowrie.sugardaddy.escalada' }),
				evento('203.0.113.12', { eventid: 'cowrie.sugardaddy.escalada' }, { escaner: 'shodan' }),
				evento('203.0.113.13', { eventid: 'cowrie.sugardaddy.escalada' }, { prueba: true })
			]);
	});
	afterAll(limpiar);

	it('cada evento en su táctica, sin escáneres ni pruebas, con sus IP', async () => {
		const t = await tacticas('24h');
		const escalada = t.matriz.find((c) => c.fase === 'escalada');
		expect(escalada?.eventos).toBeGreaterThanOrEqual(2);
		const ips = (t.ipsDe.escalada ?? []).map((x) => x.ip);
		expect(ips).toContain('203.0.113.10');
		expect(ips).toContain('203.0.113.11');
		expect(ips).not.toContain('203.0.113.12');
		expect(ips).not.toContain('203.0.113.13');
		expect((t.ipsDe.acceso ?? []).map((x) => x.ip)).toContain('203.0.113.10');
		expect(t.flujo.nodos.some((n) => n.columna === 3 && n.nombre === 'Privilege escalation')).toBe(
			true
		);
	});
});

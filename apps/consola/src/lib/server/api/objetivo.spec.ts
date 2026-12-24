// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que entiende propose_artifact de un objetivo (objetivo.ts), contra el
 * catálogo de verdad y sin base: raíces, palabras vacías, conceptos y el
 * servicio de los puertos.
 */
import { describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));
/* Sin base: el catálogo solo se lee de disco. */
vi.mock('../db', () => ({ db: {}, dbSalidas: {}, schema: {} }));

const { raiz, entenderObjetivo, coincidencias, serviciosDePuertos } = await import('./objetivo');
const { honeycosas } = await import('../catalogo');

const BASES = new Set([
	'mongodb',
	'mysql',
	'volcado-mysql',
	'redis',
	'postgresql',
	'memcached',
	'elasticsearch',
	'mssql',
	'oracle',
	'base-vectorial'
]);

describe('objetivo de propose_artifact', () => {
	it('raíces: plurales y gerundios casan con el singular', () => {
		expect(raiz('databases')).toBe('database');
		expect(raiz('panels')).toBe('panel');
		expect(raiz('policies')).toBe('policy');
		expect(raiz('boxes')).toBe('box');
		expect(raiz('ssh')).toBe('ssh');
		expect(raiz('access')).toBe('access');
	});

	it('el relleno de un objetivo de detección no cuenta; los conceptos se juntan', () => {
		const o = entenderObjetivo(
			'Detect attackers scanning for exposed databases and admin panels from the internet'
		);
		expect(o.palabras).toEqual(['database', 'admin', 'panel']);
		expect(o.buscados.map((b) => b.clave)).toEqual(['database', 'admin panel']);
		expect(entenderObjetivo('SSH server').palabras).toEqual(['ssh', 'server']);
	});

	it('los puertos dicen su servicio', () => {
		expect(serviciosDePuertos(['27017/tcp', '6379/tcp', '9999/tcp'])).toEqual(['mongodb', 'redis']);
	});
});

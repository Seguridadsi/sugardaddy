// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo puro del nombre público (nombre-publico.ts): qué IP se admite y cuál se propone.
 * La ruta del actualizador, contra la base, en nombre-publico-base.spec.ts.
 */
import { describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: {} }));
vi.mock('./db', () => ({ db: {}, schema: {} }));
vi.mock('./canal', () => ({}));
vi.mock('./consultas', () => ({}));
vi.mock('./registro', () => ({}));

const { ipAdmitida, ipSugeridaDe, nombreValido, zonaDe } = await import('./nombre-publico');

describe('IP admitida', () => {
	it('IPv4 unicast, privadas incluidas', () => {
		for (const ip of ['10.0.0.5', '192.168.1.10', '172.16.0.1', '8.8.8.8', '100.64.0.1'])
			expect(ipAdmitida(ip), ip).toBe(true);
	});

	it('fuera 0/8, 127/8, 169.254/16, 224/4, 255.255.255.255, IPv6 y nombres', () => {
		for (const ip of [
			'0.1.2.3',
			'127.0.0.1',
			'169.254.1.1',
			'224.0.0.1',
			'239.1.1.1',
			'240.0.0.1',
			'255.255.255.255',
			'::1',
			'fe80::1',
			'consola.empresa.es',
			'10.0.0.256',
			''
		])
			expect(ipAdmitida(ip), ip).toBe(false);
	});
});

describe('IP propuesta', () => {
	it('la de la dirección de la consola, si es una IP', () => {
		expect(ipSugeridaDe('192.168.1.20', ['10.0.0.5'])).toBe('192.168.1.20');
	});

	it('si es un nombre, la primera IPv4 válida que cuenta el sensor', () => {
		expect(
			ipSugeridaDe('consola.empresa.es', ['fe80::1', '127.0.0.1', '10.0.0.5', '10.0.0.6'])
		).toBe('10.0.0.5');
		expect(ipSugeridaDe(null, [42, '172.17.0.2'])).toBe('172.17.0.2');
	});

	it('sin nada que valga, ninguna', () => {
		expect(ipSugeridaDe('consola.empresa.es', [])).toBeNull();
		expect(ipSugeridaDe('127.0.0.1', ['::1'])).toBeNull();
	});
});

describe('nombre válido', () => {
	it('un nombre DNS en minúsculas, sin puerto ni ruta', () => {
		expect(nombreValido('abcdefgh2345.nodos.seguridadsi.com')).toBe(true);
		for (const n of [
			'localhost',
			'ABC.nodos.seguridadsi.com',
			'abc.nodos.seguridadsi.com:443',
			'abc.nodos.seguridadsi.com/x',
			'https://abc.nodos.seguridadsi.com',
			'-a.b.com',
			42
		])
			expect(nombreValido(n), String(n)).toBe(false);
	});
});

describe('zona del nombre', () => {
	const NOMBRE = 'abcdefgh2345.nodos.seguridadsi.com';
	it('la que dice el panel, si el nombre cuelga de ella', () => {
		expect(zonaDe({ nombre: NOMBRE, zona: 'nodos.seguridadsi.com' })).toBe('nodos.seguridadsi.com');
		expect(zonaDe({ nombre: 'abc.n.ejemplo.es', zona: 'n.ejemplo.es' })).toBe('n.ejemplo.es');
	});
	it('sin zona, o una que no casa: lo que va tras la primera etiqueta', () => {
		expect(zonaDe({ nombre: NOMBRE })).toBe('nodos.seguridadsi.com');
		expect(zonaDe({ nombre: NOMBRE, zona: 'otra.com' })).toBe('nodos.seguridadsi.com');
		expect(zonaDe({ nombre: NOMBRE, zona: 'evil com' })).toBe('nodos.seguridadsi.com');
	});
	it('sin nombre, nada', () => {
		expect(zonaDe({})).toBeNull();
	});
});

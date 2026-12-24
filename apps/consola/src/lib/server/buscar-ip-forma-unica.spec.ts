// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Tanda 16: normalizarIp no lanza nunca y da la misma forma que `ipNormalizada` del panel
 * (apps/central/src/lib/server/ip-canonica.ts). Los vectores son los de
 * apps/central/src/lib/server/ip-normalizada.spec.ts (que además cruza ambas funciones).
 * Una zona o una IPv4 mapeada en hex llegaban desde el buscador de Events, la API de investigación,
 * el formulario de acceso y los hechos `red.direcciones` del sensor: antes, 500.
 */
import { describe, expect, it } from 'vitest';
import { ipBuscada, normalizarIp } from './buscar-ip';

const casos: [unknown, string | null][] = [
	['8.8.8.8', '8.8.8.8'],
	['2001:4860:0:0:0:0:0:1', '2001:4860::1'],
	['2001:4860::0001', '2001:4860::1'],
	['2001:4860::1', '2001:4860::1'],
	['2001:4860:0:1:0:0:0:1', '2001:4860:0:1::1'],
	['2001:DB8::A', '2001:db8::a'],
	['[2001:db8::1]', '2001:db8::1'],
	['::ffff:1.2.3.4', '1.2.3.4'],
	['::FFFF:1.2.3.4', '1.2.3.4'],
	['::ffff:0102:0304', '1.2.3.4'],
	['0:0:0:0:0:ffff:102:304', '1.2.3.4'],
	['fe80::1%eth0', 'fe80::1'],
	['fe80::1%', 'fe80::1'],
	['  10.0.0.5 ', '10.0.0.5'],
	['::1', '::1'],
	['01.2.3.4', null],
	['1.2.3', null],
	['', null],
	['no es una ip', null],
	['2001:db8::1%eth0%eth1x/64', null],
	['fe80::1%<script>', null],
	['x'.repeat(200), null],
	[null, null],
	[42, null],
	[{}, null]
];

describe('normalizarIp: forma única, sin lanzar', () => {
	for (const [entrada, salida] of casos)
		it(`${JSON.stringify(entrada)?.slice(0, 40)} -> ${salida}`, () => {
			expect(normalizarIp(entrada as string)).toBe(salida);
		});

	it('es idempotente', () => {
		for (const [, salida] of casos) if (salida) expect(normalizarIp(salida)).toBe(salida);
	});
});

describe('ipBuscada con zona', () => {
	it('una IP con zona se busca como la IP sin zona', () => {
		expect(ipBuscada('fe80::1%eth0')).toEqual({ clase: 'ip', ip: 'fe80::1' });
		expect(ipBuscada('::ffff:0102:0304')).toEqual({ clase: 'ip', ip: '1.2.3.4' });
	});
	it('un CIDR con zona no es un CIDR (sería un error en la consulta); es texto', () => {
		expect(ipBuscada('fe80::1%eth0/64')).toBeNull();
	});
});

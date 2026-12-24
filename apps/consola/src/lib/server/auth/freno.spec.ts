// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { Freno, claveIp } from './freno';

describe('Freno', () => {
	it('deja pasar hasta el tope por clave y ventana, y vuelve a abrir en la siguiente', () => {
		const f = new Freno(3, 1000);
		expect([1, 2, 3, 4].map(() => f.pasa('a', 0))).toEqual([true, true, true, false]);
		expect(f.pasa('b', 0)).toBe(true);
		expect(f.pasa('a', 999)).toBe(false);
		expect(f.pasa('a', 1000)).toBe(true);
	});

	it('muchas claves distintas no lo hacen crecer sin fin', () => {
		const f = new Freno(1, 60_000);
		for (let i = 0; i < 25_000; i++) f.pasa(`ip:${i}`, i);
		expect((f as unknown as { ventanas: Map<string, unknown> }).ventanas.size).toBeLessThanOrEqual(
			10_000
		);
	});

	it('las peticiones sin IP comparten cupo', () => {
		expect(claveIp(null)).toBe(claveIp(undefined));
		expect(claveIp('203.0.113.1')).not.toBe(claveIp('203.0.113.2'));
	});

	it('una IPv6 se frena por su /64 y la ::ffff:a.b.c.d por su IPv4', () => {
		expect(claveIp('2001:db8:1:2::1')).toBe(claveIp('2001:db8:1:2:aaaa:bbbb:cccc:dddd'));
		expect(claveIp('2001:db8:1:2::1')).toBe(claveIp('2001:0DB8:1:2:0:0:0:9'));
		expect(claveIp('2001:db8:1:2::1')).not.toBe(claveIp('2001:db8:1:3::1'));
		expect(claveIp('::ffff:203.0.113.7')).toBe(claveIp('203.0.113.7'));
		expect(claveIp('fe80::1%eth0')).toBe(claveIp('fe80::2'));
	});

	it('la IPv4 mapeada en hexadecimal es esa IPv4, no el /64 de ceros que compartirían todas', () => {
		expect(claveIp('::ffff:cb00:7107')).toBe(claveIp('203.0.113.7'));
		expect(claveIp('0:0:0:0:0:FFFF:cb00:7107')).toBe(claveIp('203.0.113.7'));
		expect(claveIp('::ffff:cb00:7108')).not.toBe(claveIp('::ffff:cb00:7107'));
	});

	it('el puerto y los corchetes no dan un cupo nuevo en cada conexión', () => {
		expect(claveIp('203.0.113.7:51000')).toBe(claveIp('203.0.113.7:51001'));
		expect(claveIp('203.0.113.7:51000')).toBe(claveIp('203.0.113.7'));
		expect(claveIp('[2001:db8:1:2::1]:443')).toBe(claveIp('2001:db8:1:2::9'));
		expect(claveIp('[fe80::1%eth0]:443')).toBe(claveIp('fe80::2'));
	});

	it('lo que no es una dirección comparte una sola clave (no hay una por texto)', () => {
		const a = claveIp('unknown');
		for (const x of [
			'x1',
			'1.2.3',
			'999.1.1.1',
			'1.2.3.04',
			'a'.repeat(300),
			'g::1',
			'1:2:3:4:5:6:7:8:9'
		])
			expect(claveIp(x), x).toBe(a);
		expect(a).not.toBe(claveIp('203.0.113.7'));
	});

	it('quien gasta su cupo no lo recupera llenando el mapa con otras redes', () => {
		const f = new Freno(2, 60_000);
		expect([f.pasa('malo', 0), f.pasa('malo', 0), f.pasa('malo', 0)]).toEqual([true, true, false]);
		/* 25.000 redes distintas, cada una con un solo intento: hace podar varias veces. */
		for (let i = 0; i < 25_000; i++) f.pasa(`ip:${i}`, 1 + i);
		expect(f.pasa('malo', 30_000)).toBe(false);
		expect(f.pasa('malo', 60_000)).toBe(true);
	});
});

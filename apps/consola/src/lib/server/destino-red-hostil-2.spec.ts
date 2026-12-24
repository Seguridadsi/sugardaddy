// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { ErrorDestino, esPrivada, motivoHost, motivoIp, resolver } from './destino-red';

/*
 * Segunda pasada (2026-12-06): direcciones escritas como las entiende
 * getaddrinfo (decimal, hexadecimal, octal, abreviadas), nombres con punto final
 * o de otro alfabeto, y la zona de IPv6. isIP() de Node solo acepta la forma
 * canónica, así que esas pasan la primera mirada como «nombre»: lo que las
 * para es mirar la dirección a la que resuelven, después, y conectar a ella.
 */
describe('direcciones internas escritas con otra notación', () => {
	/*
	 * Según el sistema (glibc, musl, macOS) la resuelve como la dirección interna o no
	 * la encuentra: de cualquiera de las dos formas, no se sale.
	 */
	const nunca = [
		'2130706433',
		'0x7f000001',
		'0x7f.1',
		'127.1',
		'127.0.1',
		'0',
		'2852039166',
		'0xa9fea9fe',
		'0251.0376.0251.0376',
		'169.254.169.254.',
		'127.0.0.1.',
		'localhost.',
		'127.0.0.1.nip.invalid',
		'[::ffff:7f00:1]',
		'::ffff:127.0.0.1%25eth0',
		'0:0:0:0:0:ffff:7f00:1',
		'[::ffff:a9fe:a9fe]'
	];
	for (const h of nunca)
		it(`resolver(${JSON.stringify(h)}) no llega a una dirección interna`, async () => {
			await expect(resolver(h)).rejects.toBeInstanceOf(ErrorDestino);
		});

	it('nombres con otro alfabeto, ancho completo o caracteres de control no son un servidor', () => {
		for (const h of [
			'１２７.０.０.１',
			'127。0。0。1',
			'münchen.de',
			'ｌｏｃａｌｈｏｓｔ',
			'127.0.0.1\u0000',
			'local\nhost',
			'a b',
			'//127.0.0.1',
			'127.0.0.1/',
			'user@127.0.0.1',
			'127.0.0.1:80'
		])
			expect(motivoHost(h), JSON.stringify(h)).not.toBeNull();
	});

	it('la zona de una IPv6 no cambia lo que es: una interna con zona sigue siendo interna', () => {
		for (const ip of ['::1%lo', '::ffff:127.0.0.1%x', '::ffff:a9fe:a9fe%1', 'fe80::1%25eth0'])
			expect(motivoIp(ip), ip).not.toBeNull();
	});

	it('una pública con una zona que parece privada no pasa por privada (sin cifrar solo a privadas)', () => {
		for (const ip of [
			'2001:db8::1%10.0.0.1',
			'::ffff:8.8.8.8%10.0.0.1',
			'8.8.8.8%10.0.0.1',
			'2606:4700::1111%fc00'
		])
			expect(esPrivada(ip), ip).toBe(false);
	});

	it('las privadas de verdad lo son, también mapeadas', () => {
		for (const ip of ['10.1.2.3', '::ffff:192.168.0.9', 'fd12:3456::1', '172.31.255.255'])
			expect(esPrivada(ip), ip).toBe(true);
		for (const ip of ['172.32.0.1', '11.0.0.1', '::ffff:8.8.8.8'])
			expect(esPrivada(ip), ip).toBe(false);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { esDeMetadatos, motivoHost, motivoIp } from './destino-red';

/*
 * Formas de escribir una dirección interna que no son «127.0.0.1» a secas:
 * IPv4 metida dentro de una IPv6 (compatible, mapeada, NAT64, 6to4, Teredo) y
 * variantes de nombre. Ninguna debe pasar como destino de un envío.
 */
describe('destinos internos escritos de otra forma', () => {
	const bloqueadas = [
		'127.0.0.1',
		'::1',
		'0:0:0:0:0:0:0:1',
		'::ffff:127.0.0.1',
		'::ffff:7f00:1',
		'::ffff:0:127.0.0.1',
		'::ffff:0:a9fe:a9fe',
		'::127.0.0.1',
		'::7f00:1',
		'::a9fe:a9fe',
		'::169.254.169.254',
		'::ffff:a9fe:a9fe',
		'64:ff9b::a9fe:a9fe',
		'64:ff9b::7f00:1',
		'64:ff9b:1::7f00:1',
		'2002:7f00:1::',
		'2002:a9fe:a9fe::',
		'2001:0:7f00:1::',
		'fec0::1',
		'0.0.0.0',
		'::',
		'100.100.100.200',
		'168.63.129.16',
		'fe80::1%eth0',
		'fd00:ec2::254',
		'192.0.0.192'
	];
	for (const ip of bloqueadas)
		it(`${ip} se rechaza`, () => {
			expect(motivoIp(ip)).not.toBeNull();
		});

	it('una dirección pública normal sigue valiendo, también escrita en IPv6 mapeada', () => {
		expect(motivoIp('93.184.216.34')).toBeNull();
		expect(motivoIp('2606:4700:4700::1111')).toBeNull();
		expect(motivoIp('::ffff:93.184.216.34')).toBeNull();
	});

	it('los nombres del propio nodo se rechazan con mayúsculas y con punto final', () => {
		for (const h of [
			'localhost.',
			'LOCALHOST',
			'a.localhost.',
			'[::1]',
			'host.docker.internal.',
			'Postgres.',
			'consola.'
		])
			expect(motivoHost(h), h).not.toBeNull();
	});

	it('esDeMetadatos: solo las de enlace local y servicios de la nube, también en IPv6 mapeada', () => {
		for (const ip of [
			'169.254.169.254',
			'::ffff:a9fe:a9fe',
			'100.100.100.200',
			'fe80::1%eth0',
			'fd00:ec2::254'
		])
			expect(esDeMetadatos(ip), ip).toBe(true);
		for (const ip of ['93.184.216.34', '10.0.0.5', '127.0.0.1', 'no-es-ip'])
			expect(esDeMetadatos(ip), ip).toBe(false);
	});
});

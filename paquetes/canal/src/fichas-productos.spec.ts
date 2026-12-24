// SPDX-License-Identifier: AGPL-3.0-only
import { createPrivateKey, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
	formaDeRuta,
	generarClaves,
	huellaFichaProducto,
	sondeoValido,
	verificarFichaProducto
} from './index.ts';

const firmar = (privada: string, texto: string) =>
	sign(
		null,
		Buffer.from(texto),
		createPrivateKey({ key: Buffer.from(privada, 'base64'), format: 'der', type: 'pkcs8' })
	).toString('base64');

describe('fichas de producto firmadas', () => {
	const panel = generarClaves();
	const ficha = { formato: 1, id: 'acme-vpn', producto: 'vpn', cabeceras: {}, respuestas: [] };
	const texto = JSON.stringify({
		version: 1,
		tipo: 'ficha-producto',
		emitida: '2026-12-17T00:00:00.000Z',
		ficha
	});
	const f = { lista: texto, firma: firmar(panel.privada, texto) };

	it('con la clave del panel y del producto pedido, sí; devuelve la ficha como la lee la trampa', () => {
		expect(verificarFichaProducto(f, [panel.publica], 'acme-vpn')).toEqual({
			ok: true,
			producto: 'acme-vpn',
			ficha: JSON.stringify(ficha),
			emitida: '2026-12-17T00:00:00.000Z'
		});
		expect(huellaFichaProducto(texto)).toMatch(/^[0-9a-f]{64}$/);
	});

	it('firmada por otro, tocada, de otro producto o de otro tipo, no', () => {
		const otra = generarClaves();
		const motivo = (x: unknown, p = 'acme-vpn') =>
			(verificarFichaProducto(x, panel.publica, p) as { motivo?: string }).motivo;
		expect(motivo({ ...f, firma: firmar(otra.privada, texto) })).toBe(
			'sheet not signed by Central'
		);
		expect(motivo({ ...f, lista: texto.replace('vpn"', 'vpm"') })).toBe(
			'sheet not signed by Central'
		);
		expect(motivo(f, 'otro-producto')).toBe('not the sheet of that product');
		const lista = texto.replace('ficha-producto', 'listas-agentes');
		expect(motivo({ lista, firma: firmar(panel.privada, lista) })).toBe('not a product sheet');
		expect(motivo({ ...f, delegacion: {} })).toBe('a sheet from Central carries no certificate');
		expect(motivo(null)).toBe('does not have the form of a signed sheet');
	});
});

describe('sondeos de producto', () => {
	it('la forma de la ruta deja solo los nombres de los parámetros, sin repetir y en orden', () => {
		expect(formaDeRuta('/a/b?x=1&cmd=id&x=2')).toBe('/a/b?cmd&x');
		expect(formaDeRuta('/a/b')).toBe('/a/b');
		expect(formaDeRuta('/a?')).toBe('/a');
		expect(formaDeRuta('/' + 'x'.repeat(400))).toHaveLength(300);
	});

	it('valida lo que sube el nodo', () => {
		const ok = { producto: 'acme-vpn', metodo: 'GET', ruta: '/x?cmd', ips: 2, veces: 5 };
		expect(sondeoValido(ok)).toBe(true);
		expect(sondeoValido({ ...ok, producto: 'Acme' })).toBe(false);
		expect(sondeoValido({ ...ok, metodo: 'get' })).toBe(false);
		expect(sondeoValido({ ...ok, ruta: 'x' })).toBe(false);
		expect(sondeoValido({ ...ok, veces: 1 })).toBe(false);
		expect(sondeoValido({ ...ok, ips: 0, veces: 0 })).toBe(false);
		expect(sondeoValido(null)).toBe(false);
	});
});

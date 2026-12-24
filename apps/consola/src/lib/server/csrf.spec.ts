// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { csrfRechaza } from './csrf';

const pet = (metodo: string, sitio: string | null, tipo: string | null = null) =>
	new Request('https://consola.example/x', {
		method: metodo,
		headers: {
			...(sitio ? { 'sec-fetch-site': sitio } : {}),
			...(tipo ? { 'content-type': tipo } : {})
		},
		body: metodo === 'GET' ? undefined : '{}'
	});

describe('csrfRechaza', () => {
	it('corta lo que cambia algo desde otro sitio, también sin Content-Type o con JSON', () => {
		for (const metodo of ['POST', 'PUT', 'PATCH', 'DELETE'])
			for (const sitio of ['same-site', 'cross-site'])
				for (const tipo of [null, 'application/json', 'application/x-www-form-urlencoded'])
					expect(csrfRechaza(pet(metodo, sitio, tipo)), `${metodo} ${sitio} ${tipo}`).toBe(true);
	});

	it('deja pasar el mismo origen, lo que teclea el usuario, sin cabecera y los GET', () => {
		expect(csrfRechaza(pet('POST', 'same-origin'))).toBe(false);
		expect(csrfRechaza(pet('POST', 'none'))).toBe(false);
		expect(csrfRechaza(pet('POST', null))).toBe(false);
		expect(csrfRechaza(pet('GET', 'cross-site'))).toBe(false);
	});
});

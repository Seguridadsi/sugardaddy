// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La protección CSRF de los formularios (origen-formularios.ts): la regla de SvelteKit y
 * el nombre público del nodo como única excepción, solo si el Origin y el Host son
 * exactamente ese nombre.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
	csrfRechazada,
	porNombrePublico,
	rechazadaPorKit,
	respuestaCsrf,
	type PeticionCsrf
} from './origen-formularios';

const PROPIO = 'https://consola.empresa.es';
const NOMBRE = 'abcdefgh2345.nodos.seguridadsi.com';
const form = (p: Partial<PeticionCsrf>): PeticionCsrf => ({
	metodo: 'POST',
	tipo: 'application/x-www-form-urlencoded',
	origen: PROPIO,
	propio: PROPIO,
	host: 'consola.empresa.es',
	...p
});
const activo = async () => NOMBRE;
const ninguno = async () => null;

describe('la regla de Kit', () => {
	it('deja pasar el formulario del propio origen y lo que no es un formulario', () => {
		expect(rechazadaPorKit(form({}))).toBe(false);
		expect(rechazadaPorKit(form({ metodo: 'GET', origen: 'https://otro.es' }))).toBe(false);
		expect(rechazadaPorKit(form({ tipo: 'application/json', origen: 'https://otro.es' }))).toBe(
			false
		);
	});

	it('rechaza un formulario de otro origen, sin Origin o sin tipo', () => {
		expect(rechazadaPorKit(form({ origen: 'https://otro.es' }))).toBe(true);
		expect(rechazadaPorKit(form({ origen: null }))).toBe(true);
		expect(rechazadaPorKit(form({ tipo: null, origen: 'https://otro.es' }))).toBe(true);
		for (const tipo of [
			'multipart/form-data; boundary=x',
			'text/plain',
			'TEXT/PLAIN;charset=utf-8',
			'application/x-sveltekit-formdata',
			'text/ping'
		])
			expect(rechazadaPorKit(form({ tipo, origen: 'https://otro.es' })), tipo).toBe(true);
		for (const metodo of ['PUT', 'PATCH', 'DELETE'])
			expect(rechazadaPorKit(form({ metodo, origen: 'https://otro.es' }))).toBe(true);
	});
});

describe('el nombre público', () => {
	const porElNombre = form({ origen: `https://${NOMBRE}`, host: NOMBRE });

	it('acepta el formulario que llega por el nombre público activo', async () => {
		expect(await csrfRechazada(porElNombre, activo)).toBe(false);
		expect(await csrfRechazada({ ...porElNombre, host: `${NOMBRE}:443` }, activo)).toBe(false);
		expect(await csrfRechazada({ ...porElNombre, host: NOMBRE.toUpperCase() }, activo)).toBe(false);
	});

	it('sin nombre público activo, se rechaza como siempre', async () => {
		expect(await csrfRechazada(porElNombre, ninguno)).toBe(true);
	});

	it('solo para ese nombre exacto, por https y con el Host de ese nombre', async () => {
		for (const p of [
			{ origen: `https://x.${NOMBRE}`, host: `x.${NOMBRE}` },
			{ origen: `https://${NOMBRE}.evil.com`, host: `${NOMBRE}.evil.com` },
			{ origen: `http://${NOMBRE}`, host: NOMBRE },
			{ origen: `https://${NOMBRE}:8443`, host: `${NOMBRE}:8443` },
			{ origen: `https://${NOMBRE}`, host: 'consola.empresa.es' },
			{ origen: 'https://otro.es', host: NOMBRE },
			{ origen: null, host: NOMBRE },
			{ origen: `https://${NOMBRE}`, host: null }
		])
			expect(await csrfRechazada(form(p), activo), JSON.stringify(p)).toBe(true);
		expect(porNombrePublico(porElNombre, null)).toBe(false);
	});

	it('lo normal no lee el nombre público', async () => {
		let leido = false;
		const espia = async () => {
			leido = true;
			return NOMBRE;
		};
		expect(await csrfRechazada(form({}), espia)).toBe(false);
		expect(leido).toBe(false);
	});
});

describe('el cableado', () => {
	it('responde como Kit', async () => {
		const r = respuestaCsrf('POST', 'application/json');
		expect(r.status).toBe(403);
		expect(await r.json()).toEqual({ message: 'Cross-site POST form submissions are forbidden' });
		expect(await respuestaCsrf('DELETE', null).text()).toBe(
			'Cross-site DELETE form submissions are forbidden'
		);
	});

	it('Kit no comprueba y el gancho sí: si se quita uno, el otro tiene que volver', () => {
		const vite = readFileSync(new URL('../../../vite.config.ts', import.meta.url), 'utf8');
		expect(vite).toMatch(/csrf: \{ trustedOrigins: \['\*'\] \}/);
		const ganchos = readFileSync(new URL('../../hooks.server.ts', import.meta.url), 'utf8');
		expect(ganchos).toMatch(/await csrfRechazada\(/);
		expect(ganchos).toMatch(/return respuestaCsrf\(/);
	});
});

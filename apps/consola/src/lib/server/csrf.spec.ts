/*
 * La comprobación de origen de los formularios (csrf.ts): la de SvelteKit, con
 * el ACS de SAML como única ruta que acepta un POST de otro origen.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { csrfRechaza } from './csrf';

const URLC = (ruta: string) => new URL(`https://consola.example${ruta}`);
const pet = (metodo: string, tipo: string | null, origen: string | null) =>
	new Request('https://consola.example/x', {
		method: metodo,
		headers: {
			...(tipo ? { 'content-type': tipo } : {}),
			...(origen ? { origin: origen } : {})
		},
		body: metodo === 'GET' ? undefined : 'a=1'
	});

describe('csrf', () => {
	it('rechaza formularios de otro origen o sin origen, como SvelteKit', () => {
		const ruta = URLC('/settings?/samlGuardar');
		for (const tipo of [
			'application/x-www-form-urlencoded',
			'multipart/form-data; boundary=x',
			'text/plain;charset=UTF-8',
			'application/x-sveltekit-formdata'
		]) {
			expect(csrfRechaza(pet('POST', tipo, 'https://malo.example'), ruta)).toBe(true);
			expect(csrfRechaza(pet('POST', tipo, null), ruta)).toBe(true);
			expect(csrfRechaza(pet('DELETE', tipo, 'null'), ruta)).toBe(true);
		}
	});

	it('deja pasar el mismo origen, JSON y los GET', () => {
		const ruta = URLC('/settings');
		expect(
			csrfRechaza(pet('POST', 'application/x-www-form-urlencoded', 'https://consola.example'), ruta)
		).toBe(false);
		expect(csrfRechaza(pet('POST', 'application/json', 'https://malo.example'), ruta)).toBe(false);
		expect(csrfRechaza(pet('GET', null, 'https://malo.example'), ruta)).toBe(false);
	});

	it('el ACS de SAML acepta el POST del proveedor; nada más se parece', () => {
		const idp = pet('POST', 'application/x-www-form-urlencoded', 'https://adfs.banco.example');
		expect(csrfRechaza(idp, URLC('/auth/saml/acs'))).toBe(false);
		expect(csrfRechaza(idp, URLC('/auth/saml/acs/'))).toBe(true);
		expect(csrfRechaza(idp, URLC('/auth/saml/acsx'))).toBe(true);
		expect(csrfRechaza(idp, URLC('/auth/saml/login'))).toBe(true);
	});
});

/*
 * AUTH-06 (auditoría del 2026-11-24): con `trustedOrigins: ['*']`, SvelteKit ya no
 * mira el origen y csrf.ts es la única guarda. Que no se pierda ni se quede detrás
 * de una ruta: el handle la llama antes de resolver nada, y la sesión sigue con
 * SameSite=Lax (un POST de otro sitio no la lleva).
 */
describe('la guarda de CSRF no se pierde', () => {
	const hooks = readFileSync(new URL('../../hooks.server.ts', import.meta.url), 'utf8');
	const cuerpo = hooks.slice(hooks.indexOf('export const handle'));

	it('el handle llama a csrfRechaza antes del primer resolve', () => {
		const guarda = cuerpo.indexOf('csrfRechaza(event.request, event.url)');
		expect(guarda).toBeGreaterThan(0);
		expect(guarda).toBeLessThan(cuerpo.indexOf('resolve('));
	});

	it('trustedOrigins abierto solo con la guarda propia', () => {
		const vite = readFileSync(new URL('../../../vite.config.ts', import.meta.url), 'utf8');
		if (vite.includes("trustedOrigins: ['*']")) expect(hooks).toContain('csrfRechaza');
	});

	it('la cookie de sesión no es SameSite=None', () => {
		const sesion = readFileSync(new URL('./auth/sesion.ts', import.meta.url), 'utf8');
		expect(sesion).toMatch(/sameSite: '(lax|strict)'/);
		expect(sesion).not.toMatch(/sameSite: 'none'/);
	});
});

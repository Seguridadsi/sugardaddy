// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El origen de la petición para WebAuthn y la vuelta de Entra/OIDC (origen-peticion.ts):
 * el nombre público solo cuando la petición ha llegado exactamente por él.
 */
import { describe, expect, it, vi } from 'vitest';

const entorno = vi.hoisted(() => ({ env: {} as Record<string, string | undefined> }));
vi.mock('#lib/server/entorno.ts', () => entorno);
vi.mock('./nombre-publico', () => ({ nombrePublicoActivo: async () => null }));

const { origenDe, origenDePeticion, rpIdDe } = await import('./origen-peticion');

const NOMBRE = 'abcdefgh2345.nodos.seguridadsi.com';
const ORIGIN = 'https://192.168.1.10';

const evento = (host: string | null, cabeceras: Record<string, string> = {}) => ({
	url: new URL(`${ORIGIN}/sign-in`),
	request: new Request(`${ORIGIN}/sign-in`, {
		headers: { ...(host ? { host } : {}), ...cabeceras }
	})
});

describe('origen de la petición', () => {
	it('por el nombre público activo: https://<nombre>, con o sin :443 y en mayúsculas', async () => {
		const activo = async () => NOMBRE;
		for (const host of [NOMBRE, `${NOMBRE}:443`, NOMBRE.toUpperCase()])
			expect(await origenDePeticion(evento(host), activo), host).toBe(`https://${NOMBRE}`);
		expect(rpIdDe(await origenDePeticion(evento(NOMBRE), activo))).toBe(NOMBRE);
	});

	it('por la dirección de siempre: url.origin, sin leer el nombre público', async () => {
		const leer = vi.fn(async () => NOMBRE);
		expect(await origenDePeticion(evento('192.168.1.10'), leer)).toBe(ORIGIN);
		expect(await origenDePeticion(evento(null), leer)).toBe(ORIGIN);
		expect(leer).not.toHaveBeenCalled();
		expect(rpIdDe(ORIGIN)).toBe('192.168.1.10');
	});

	it('otro nombre, un nombre apagado o un sufijo parecido: url.origin', async () => {
		expect(await origenDePeticion(evento('otro.nodos.seguridadsi.com'), async () => NOMBRE)).toBe(
			ORIGIN
		);
		expect(await origenDePeticion(evento(NOMBRE), async () => null)).toBe(ORIGIN);
		expect(await origenDePeticion(evento(`x.${NOMBRE}`), async () => NOMBRE)).toBe(ORIGIN);
		expect(await origenDePeticion(evento(`${NOMBRE}:8443`), async () => NOMBRE)).toBe(ORIGIN);
	});

	it('con HOST_HEADER manda esa cabecera, no Host', async () => {
		entorno.env.HOST_HEADER = 'x-forwarded-host';
		try {
			const e = evento('192.168.1.10', { 'x-forwarded-host': NOMBRE });
			expect(await origenDePeticion(e, async () => NOMBRE)).toBe(`https://${NOMBRE}`);
			expect(await origenDePeticion(evento(NOMBRE), async () => NOMBRE)).toBe(ORIGIN);
		} finally {
			delete entorno.env.HOST_HEADER;
		}
	});

	it('origenDe, puro', () => {
		const url = new URL(ORIGIN);
		expect(origenDe(url, NOMBRE, NOMBRE)).toBe(`https://${NOMBRE}`);
		expect(origenDe(url, NOMBRE, null)).toBe(ORIGIN);
		expect(origenDe(url, null, NOMBRE)).toBe(ORIGIN);
	});
});

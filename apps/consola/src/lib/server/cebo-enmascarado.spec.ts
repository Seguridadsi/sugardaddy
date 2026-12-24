// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { sinTokensCebo, textoSinTokensCebo } from './cebo-enmascarado';
import { detallesPermitidos } from './api/recursos';
import { json } from './api/http';

const TOKEN = 'Zq3vYc8mWk1pR7sT0uXn4bJd';
const SELLADO = 'k' + 'A'.repeat(60) + 'wxyz';

describe('ninguna salida hacia un agente lleva tokens de baliza enteros', () => {
	it('recorta la ruta /b/<token> en cualquier texto', () => {
		const t = textoSinTokensCebo(`GET https://10.0.0.5:8443/b/${TOKEN}?x=1 y /b/${SELLADO}`);
		expect(t).not.toContain(TOKEN);
		expect(t).not.toContain(SELLADO);
		expect(t).toContain('/b/…4bJd?x=1');
		expect(t).toContain('/b/…wxyz');
	});

	it('deja igual lo que no es una baliza', () => {
		expect(textoSinTokensCebo('/api/v1/events')).toBe('/api/v1/events');
		expect(textoSinTokensCebo('/b/abc')).toBe('/b/abc');
	});

	it('recorta el campo token y las rutas a cualquier profundidad, sin tocar el original', () => {
		const evento = {
			detalle: { token: TOKEN, path: `/b/${TOKEN}`, otros: [{ referer: `http://x/b/${TOKEN}` }] }
		};
		const r = sinTokensCebo(evento);
		expect(JSON.stringify(r)).not.toContain(TOKEN);
		expect(r.detalle.token).toBe('…4bJd');
		expect(evento.detalle.token).toBe(TOKEN);
	});

	it('el detalle de la API (y del MCP) de un evento de baliza sale recortado', () => {
		const d = detallesPermitidos('receptor-balizas', null, {
			token: TOKEN,
			path: `/b/${TOKEN}`,
			ua: 'curl/8'
		});
		expect(JSON.stringify(d)).not.toContain(TOKEN);
		/* En Community el receptor de balizas no va: su detalle sale sin campos, pero nunca con el token. */
		if (Object.keys(d).length) expect(d.ua).toBe('curl/8');
	});

	it('la respuesta JSON de la API recorta las rutas aunque vengan en otro campo', async () => {
		const r = json({ cualquiera: `https://n/b/${TOKEN}` });
		expect(await r.text()).not.toContain(TOKEN);
	});
});

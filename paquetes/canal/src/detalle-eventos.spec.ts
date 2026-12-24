// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import {
	bytesJson,
	enmascararSecretos,
	esNombreSecreto,
	lineaCompartible,
	lotesDeDetalle,
	mascaraSecreto,
	MAXIMO_LINEA_DETALLE,
	SECRETO_OCULTO
} from './index.ts';

describe('enmascarado de secretos en el detalle compartido', () => {
	it('reconoce los nombres de secreto por sus trozos, no por cualquier subcadena', () => {
		for (const n of [
			'password',
			'api_key',
			'apiKey',
			'x-api-key',
			'AccessToken',
			'client_secret',
			'Authorization',
			'bearer',
			'clave',
			'private_key',
			'cookie',
			'credencial'
		])
			expect(esNombreSecreto(n), n).toBe(true);
		for (const n of ['monkey', 'ruta', 'user_agent', 'prompt', 'prompt_sha256', 'bypass', 'modelo'])
			expect(esNombreSecreto(n), n).toBe(false);
	});

	it('deja los 4 primeros y los 4 últimos de un secreto largo, y tapa entero uno corto', () => {
		expect(mascaraSecreto('sk-proj-ABCDEFGHIJKLMNOP1234')).toBe('sk-p****************1234');
		expect(mascaraSecreto('abcdefghijkl')).toBe('abcd****ijkl');
		expect(mascaraSecreto('hunter2')).toBe('*******');
		/* Lo que la consola ya enmascaró se queda como está. */
		expect(mascaraSecreto('P*****d1')).toBe('P*****d1');
		expect(mascaraSecreto('[encrypted]')).toBe('[encrypted]');
	});

	it('tapa a cualquier profundidad, sin tocar el original ni lo que no es secreto', () => {
		const original = {
			eventid: 'api.peticion',
			detalle: {
				ruta: '/v1/chat/completions',
				user_agent: 'python-requests/2.31',
				api_key: 'sk-ant-api03-AAAABBBBCCCCDDDD',
				cabeceras: { Authorization: 'Bearer abcdefghijklmnopqrstuvwxyz' },
				ajustes: [{ token: 'ghp_1234567890abcdefghij' }, { nombre: 'x' }],
				secreto: { a: 1 },
				usando_password: true,
				nota: 'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"'
			}
		};
		const copia = JSON.parse(JSON.stringify(original));
		const t = enmascararSecretos(original) as typeof original;
		expect(original).toEqual(copia);
		expect(t.detalle.ruta).toBe('/v1/chat/completions');
		expect(t.detalle.user_agent).toBe('python-requests/2.31');
		expect(t.detalle.api_key).toBe('sk-a****************DDDD');
		expect(t.detalle.cabeceras.Authorization).toBe('Bear****************wxyz');
		expect((t.detalle.ajustes[0] as { token: string }).token).toBe('ghp_****************ghij');
		expect(t.detalle.secreto).toBe(SECRETO_OCULTO);
		expect(t.detalle.usando_password).toBe(true);
		expect(t.detalle.nota).not.toContain('eyJhbGciOiJIUzI1NiJ9.payload.sig');
		expect(t.detalle.nota).toMatch(/Bearer eyJh\*+\.sig/);
	});

	it('un texto que es un JSON (el `crudo` de la línea nativa) se tapa por dentro', () => {
		const crudo = JSON.stringify({
			eventid: 'web-vulnerable.credencial',
			usuario: 'admin',
			contrasena: 'Passw0rd!Real',
			ruta: '/wp-login.php'
		});
		const t = enmascararSecretos({ accion: 'autenticacion', crudo }) as { crudo: string };
		expect(t.crudo).not.toContain('Passw0rd!Real');
		expect(JSON.parse(t.crudo)).toMatchObject({ usuario: 'admin', ruta: '/wp-login.php' });
		/* Un texto cualquiera que empieza por «{» y no es JSON se deja. */
		expect((enmascararSecretos({ crudo: '{no json' }) as { crudo: string }).crudo).toBe('{no json');
	});

	it('la línea compartible es JSON válido, enmascarado y dentro del tope', () => {
		const grande = JSON.stringify({
			eventid: 'api.prompt',
			detalle: { prompt: 'x'.repeat(50_000), password: 'Primavera2024!', ruta: '/api/generate' }
		});
		const l = lineaCompartible(grande)!;
		expect(bytesJson(l)).toBeLessThanOrEqual(MAXIMO_LINEA_DETALLE);
		expect(l.recortada).toBe(true);
		const d = l.detalle as Record<string, string>;
		expect(d.ruta).toBe('/api/generate');
		expect(d.password).toBe('Prim******024!');
		expect(lineaCompartible('no es json')).toBeNull();
		expect(lineaCompartible('[1,2]')).toBeNull();
	});

	it('reparte en lotes por número y por bytes, y deja fuera lo que no cabe solo', () => {
		const ev = (n: number) => ({ id: String(n), relleno: 'a'.repeat(100) });
		const { lotes } = lotesDeDetalle(Array.from({ length: 450 }, (_, i) => ev(i)));
		expect(lotes.map((l) => l.length)).toEqual([200, 200, 50]);
		const porBytes = lotesDeDetalle(
			Array.from({ length: 10 }, (_, i) => ev(i)),
			400
		);
		expect(porBytes.lotes.every((l) => bytesJson({ eventos: l }) <= 400)).toBe(true);
		expect(porBytes.lotes.flat()).toHaveLength(10);
		const fuera = lotesDeDetalle([{ id: 'x', relleno: 'a'.repeat(1000) }, ev(1)], 400);
		expect(fuera.descartados).toBe(1);
		expect(fuera.lotes.flat()).toHaveLength(1);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { entrada, RUTA_SESION, seAcabo } from './sesion-caducada';
import { esPublica } from './rutas-publicas';

const O = 'https://consola.local';

describe('sesión caducada en la página', () => {
	it('un 401 propio a una ruta con sesión la da por acabada', () => {
		expect(seAcabo(`${O}/settings?/token`, 401, O)).toBe(true);
		expect(seAcabo('/api/sesion', 401, O)).toBe(true);
	});
	it('otros estados, otros sitios y rutas públicas, no', () => {
		expect(seAcabo(`${O}/settings`, 403, O)).toBe(false);
		expect(seAcabo(`${O}/settings`, 200, O)).toBe(false);
		expect(seAcabo('https://otro.example/settings', 401, O)).toBe(false);
		expect(seAcabo(`${O}/sign-in`, 401, O)).toBe(false);
		expect(seAcabo(`${O}/api/v1/eventos`, 401, O)).toBe(false);
	});
	it('la pregunta pide sesión (si no, nunca daría 401)', () => {
		expect(esPublica(RUTA_SESION)).toBe(false);
	});
	it('vuelve a donde estaba y avisa', () => {
		expect(entrada('/decoys?x=1')).toBe('/sign-in?volverA=%2Fdecoys%3Fx%3D1&caducada');
	});
});

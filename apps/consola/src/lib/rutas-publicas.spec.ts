// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { esPublica } from './rutas-publicas';

describe('rutas públicas', () => {
	it('abren la ruta y lo que cuelga de ella, nunca otra que solo empiece igual', () => {
		for (const r of [
			'/sign-in',
			'/sign-in/second-factor',
			'/emergency',
			'/emergency/verify',
			'/api/salud',
			'/ca-raiz.crt',
			'/auth/callback',
			'/api/sensor/plan'
		])
			expect(esPublica(r), r).toBe(true);
		for (const r of [
			'/sign-inx',
			'/emergencyx',
			'/api/salud-interna',
			'/ca-raiz.crt.bak',
			'/auth',
			'/api/sensorx',
			'/settings',
			'/alert/abc'
		])
			expect(esPublica(r), r).toBe(false);
	});
});

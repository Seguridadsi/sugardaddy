// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { leerPeticionClon, TEXTO_DERECHO } from './clonar-derecho';

describe('clonar una página exige confirmar el derecho a copiarla', () => {
	it('sin la confirmación no se clona', () => {
		for (const derecho of [undefined, false, 'true', 1, null]) {
			const r = leerPeticionClon({ url: 'https://intranet.example.com', derecho });
			expect(r.ok).toBe(false);
		}
	});
	it('con la confirmación y una dirección, sí', () => {
		expect(leerPeticionClon({ url: ' https://intranet.example.com ', derecho: true })).toEqual({
			ok: true,
			url: 'https://intranet.example.com',
			ajeno: false
		});
	});
	it('la segunda confirmación (página de un tercero) solo cuenta con un true', () => {
		for (const ajeno of [undefined, false, 'true', 1, null])
			expect(leerPeticionClon({ url: 'https://x.test', derecho: true, ajeno })).toMatchObject({
				ok: true,
				ajeno: false
			});
		expect(leerPeticionClon({ url: 'https://x.test', derecho: true, ajeno: true })).toMatchObject({
			ok: true,
			ajeno: true
		});
	});
	it('el texto de la confirmación es el de la revisión legal del 2026-11-25', () => {
		expect(TEXTO_DERECHO).toMatch(/^I confirm that this page belongs to my organization/);
		expect(TEXTO_DERECHO).toContain('must not use their logos or images');
		expect(TEXTO_DERECHO).toContain("collect real users' credentials");
	});
	it('sin dirección no hay nada que clonar', () => {
		expect(leerPeticionClon({ derecho: true }).ok).toBe(false);
		expect(leerPeticionClon(null).ok).toBe(false);
	});
});

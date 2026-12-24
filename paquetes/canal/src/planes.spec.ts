// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { MODULOS_GRATIS, MODULOS_REGISTRO, esDePago, esDeRegistro } from './planes.ts';

/* Lista definitiva de trampas gratis (Kino, 2026-12-20): docs/diseno/licencias-de-pago.md §3-4. */
describe('planes', () => {
	it('sin registro solo van cowrie y api-ia', () => {
		expect([...MODULOS_GRATIS].sort()).toEqual(['api-ia', 'cowrie']);
	});

	it('RDP es gratis en Community con registro, no sin él', () => {
		expect(MODULOS_REGISTRO.has('rdp')).toBe(true);
		expect(esDeRegistro('rdp')).toBe(true);
		expect(MODULOS_GRATIS.has('rdp')).toBe(false);
		expect(esDePago('rdp')).toBe(true); // lleva candado, que el registro abre
	});

	it('las de registro y las gratis no se solapan', () => {
		for (const m of MODULOS_REGISTRO) expect(MODULOS_GRATIS.has(m)).toBe(false);
	});
});

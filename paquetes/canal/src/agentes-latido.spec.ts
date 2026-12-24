// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { leerAgentesLatido } from './index';

describe('leerAgentesLatido', () => {
	const bueno = { dias: 90, agentes: 40, leen: 25, obedecen: 10, medianaSegundos: 12 };

	it('acepta un embudo coherente y deja solo sus campos', () => {
		expect(leerAgentesLatido({ ...bueno, ip: '1.2.3.4' })).toEqual(bueno);
		expect(leerAgentesLatido({ ...bueno, medianaSegundos: null })).toEqual({
			...bueno,
			medianaSegundos: null
		});
	});

	it('ignora lo mal formado o incoherente', () => {
		expect(leerAgentesLatido(null)).toBeUndefined();
		expect(leerAgentesLatido({ ...bueno, dias: 0 })).toBeUndefined();
		expect(leerAgentesLatido({ ...bueno, leen: 41 })).toBeUndefined();
		expect(leerAgentesLatido({ ...bueno, obedecen: -1 })).toBeUndefined();
		expect(leerAgentesLatido({ ...bueno, agentes: 1.5 })).toBeUndefined();
		expect(leerAgentesLatido({ ...bueno, medianaSegundos: '3' })).toBeUndefined();
	});
});

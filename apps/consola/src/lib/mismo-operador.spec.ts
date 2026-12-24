// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { mismoOperador, textoToma } from './mismo-operador';

describe('mismo operador por la contraseña elegida', () => {
	it('dos IP o más que eligen la misma contraseña son el mismo operador', () => {
		expect(mismoOperador({ tomaIps: 2 })).toBe(true);
		expect(mismoOperador({ tomaIps: 5 })).toBe(true);
		expect(textoToma({ tomaIps: 3 })).toMatch(/^Same operator: chosen by 3 IPs/);
	});

	it('una sola IP, o una contraseña solo probada (Cowrie), no lo es', () => {
		expect(mismoOperador({ tomaIps: 1 })).toBe(false);
		expect(mismoOperador({ tomaIps: 0 })).toBe(false);
		expect(mismoOperador({})).toBe(false);
		expect(textoToma({ tomaIps: 1 })).toMatch(/^Chosen by 1 IP/);
		expect(textoToma({ tomaIps: 0 })).toBeNull();
	});
});

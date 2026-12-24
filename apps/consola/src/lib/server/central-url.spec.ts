// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { CENTRAL_DE_SERIE, centralDelNodo } from './central-url';

describe('centralDelNodo', () => {
	it('sin nada, la de serie', () => {
		expect(centralDelNodo({})).toBe(CENTRAL_DE_SERIE);
	});

	it('una variable vacía cuenta como no puesta', () => {
		expect(centralDelNodo({ SUGARDADDY_PANEL_URL: '', PANEL_URL: '  ' })).toBe(CENTRAL_DE_SERIE);
	});

	it('la central que dio de alta al nodo (la de un MSP) manda sobre la de serie', () => {
		expect(centralDelNodo({ PANEL_URL: 'https://central.msp.example/' })).toBe(
			'https://central.msp.example'
		);
	});

	it('SUGARDADDY_PANEL_URL la sustituye a mano, y se quitan las barras finales', () => {
		expect(
			centralDelNodo({
				SUGARDADDY_PANEL_URL: 'http://localhost:5174//',
				PANEL_URL: 'https://central.msp.example'
			})
		).toBe('http://localhost:5174');
	});
});

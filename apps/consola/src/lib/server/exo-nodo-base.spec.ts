// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { hayQueTenerExo, VIDA_PEDIDO_MS } from './exo-nodo-base';

describe('hayQueTenerExo', () => {
	const ahora = Date.parse('2026-12-02T10:00:00Z');
	it('con el conector guardado, siempre', () => {
		expect(hayQueTenerExo(true, null, ahora)).toBe(true);
	});
	it('sin conector ni prueba, no', () => {
		expect(hayQueTenerExo(false, null, ahora)).toBe(false);
		expect(hayQueTenerExo(false, 'basura', ahora)).toBe(false);
	});
	it('tras una prueba, solo un rato', () => {
		const hace = (ms: number) => new Date(ahora - ms).toISOString();
		expect(hayQueTenerExo(false, hace(60_000), ahora)).toBe(true);
		expect(hayQueTenerExo(false, hace(VIDA_PEDIDO_MS + 1), ahora)).toBe(false);
	});
	it('una fecha del futuro lejano no lo deja encendido para siempre', () => {
		expect(hayQueTenerExo(false, new Date(ahora + 3_600_000).toISOString(), ahora)).toBe(false);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { sensoresActivos } from './sensores-activos';

describe('sensoresActivos', () => {
	it('deja fuera a los retirados y respeta el orden', () => {
		const lista = [
			{ id: 'a', retirado: null },
			{ id: 'b', retirado: '2026-12-05T21:22:00Z' },
			{ id: 'c' }
		];
		expect(sensoresActivos(lista).map((x) => x.id)).toEqual(['a', 'c']);
	});
});

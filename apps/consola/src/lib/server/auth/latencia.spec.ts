// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { conPiso } from './latencia';

describe('conPiso', () => {
	it('una tarea rápida tarda al menos el suelo, y devuelve su valor', async () => {
		const t = Date.now();
		expect(await conPiso(120, async () => 7)).toBe(7);
		expect(Date.now() - t).toBeGreaterThanOrEqual(115);
	});

	it('también cuando la tarea falla, y el error sigue siendo el suyo', async () => {
		const t = Date.now();
		await expect(
			conPiso(120, async () => {
				throw new Error('boom');
			})
		).rejects.toThrow('boom');
		expect(Date.now() - t).toBeGreaterThanOrEqual(115);
	});

	it('una tarea más lenta que el suelo no se alarga', async () => {
		const t = Date.now();
		await conPiso(20, () => new Promise((r) => setTimeout(r, 80)));
		expect(Date.now() - t).toBeLessThan(160);
	});
});

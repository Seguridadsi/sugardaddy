// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { ritmoDeRafagas } from './ritmo-rafagas';

/* Instantes (ms) de rachas de peticiones a ~1 s con las pausas dadas (s) entre racha y racha. */
function rachas(tamanos: number[], pausas: number[], huecoMs = 1000, inicio = 1_700_000_000_000) {
	const t: number[] = [];
	let x = inicio;
	tamanos.forEach((n, i) => {
		for (let k = 0; k < n; k++) {
			t.push(x);
			x += huecoMs + (k % 2 ? 40 : -30);
		}
		/* El último hueco de la racha ya se sumó: se resta y se pone la pausa. */
		x += (pausas[i % pausas.length] ?? 0) * 1000 - huecoMs;
	});
	return t;
}

describe('ritmo de ráfagas y pausas (Unit 42)', () => {
	it('reconoce rachas de 1 a 14 a ~1 s con pausas de 25 a 31 s', () => {
		const t = rachas([3, 14, 1, 7, 5, 9], [27, 31, 25, 29, 26]);
		const r = ritmoDeRafagas(t);
		expect(r).not.toBeNull();
		expect(r!.rafagas).toBe(6);
		expect(r!.tamanos).toEqual([3, 14, 1, 7, 5, 9]);
		expect(r!.pausas).toHaveLength(5);
		expect(r!.huecoMediano).toBeGreaterThan(0.9);
		expect(r!.huecoMediano).toBeLessThan(1.1);
	});

	it('no salta con un escáner constante (una petición por segundo, sin pausas)', () => {
		const t = Array.from({ length: 200 }, (_, i) => 1_700_000_000_000 + i * 1000);
		expect(ritmoDeRafagas(t)).toBeNull();
	});

	it('no salta con un escáner rápido ni con uno lento y constante', () => {
		expect(
			ritmoDeRafagas(Array.from({ length: 300 }, (_, i) => 1_700_000_000_000 + i * 200))
		).toBeNull();
		expect(
			ritmoDeRafagas(Array.from({ length: 30 }, (_, i) => 1_700_000_000_000 + i * 28_000))
		).toBeNull();
	});

	it('no salta con una persona: huecos irregulares de segundos a minutos', () => {
		const huecos = [4, 9, 2, 41, 6, 15, 3, 88, 7, 22, 5, 12, 60, 8, 19, 3, 31, 6];
		let x = 1_700_000_000_000;
		const t = [x];
		for (const h of huecos) t.push((x += h * 1000));
		expect(ritmoDeRafagas(t)).toBeNull();
	});

	it('no salta con una monitorización cada 30 s, ni con tres comprobaciones seguidas cada 30 s', () => {
		const latido = Array.from({ length: 40 }, (_, i) => 1_700_000_000_000 + i * 30_000);
		expect(ritmoDeRafagas(latido)).toBeNull();
		/* Tres comprobaciones a 1 s y 28 s de pausa clavados: siempre lo mismo. */
		const t: number[] = [];
		for (let i = 0; i < 12; i++)
			for (let k = 0; k < 3; k++) t.push(1_700_000_000_000 + i * 30_000 + k * 1000);
		expect(ritmoDeRafagas(t)).toBeNull();
	});

	it('no salta con pocas pausas ni con una racha de más de 14', () => {
		expect(ritmoDeRafagas(rachas([3, 5, 2], [27, 30]))).toBeNull();
		expect(ritmoDeRafagas(rachas([3, 20, 4, 5, 6], [27, 30, 25, 29]))).toBeNull();
	});

	it('no salta con pausas fuera del rango de 25 a 31 s', () => {
		expect(ritmoDeRafagas(rachas([3, 5, 2, 8, 4, 6], [12, 15, 10, 14, 11]))).toBeNull();
		expect(ritmoDeRafagas(rachas([3, 5, 2, 8, 4, 6], [90, 120, 100, 95, 130]))).toBeNull();
	});

	it('la misma acción vista dos veces cuenta una', () => {
		const t = rachas([3, 14, 1, 7, 5, 9], [27, 31, 25, 29, 26]).flatMap((x) => [x, x + 10]);
		expect(ritmoDeRafagas(t)?.tamanos).toEqual([3, 14, 1, 7, 5, 9]);
	});

	it('con instantes raros no falla', () => {
		expect(ritmoDeRafagas([])).toBeNull();
		expect(ritmoDeRafagas([NaN, 5, Infinity])).toBeNull();
	});
});

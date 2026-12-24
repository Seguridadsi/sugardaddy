// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { MINIMO_HUECOS, ritmoPorAgente, type FilaRitmo } from './ritmo-agentes';

const T0 = Date.UTC(2026, 11, 1, 10);
/* Una racha de una dirección: n+1 eventos separados por `cada` ms. */
const racha = (
	ip: string,
	atacante: string | null,
	cada: number,
	n: number,
	desde = T0
): FilaRitmo[] =>
	Array.from({ length: n + 1 }, (_, i) => ({
		ip,
		atacante,
		cuando: new Date(desde + i * cada).toISOString()
	}));

describe('ritmoPorAgente', () => {
	it('mide el hueco entre acciones por agente', () => {
		const r = ritmoPorAgente([
			...racha('198.51.100.1', 'ARTEX', 2000, 30),
			...racha('198.51.100.2', 'CyberStrike', 8000, 30)
		]);
		expect(r).toEqual([
			{ nombre: 'ARTEX', direcciones: 1, huecos: 30, p25: 2, mediana: 2, p75: 2 },
			{ nombre: 'CyberStrike', direcciones: 1, huecos: 30, p25: 8, mediana: 8, p75: 8 }
		]);
	});

	it('las pausas largas (otra sesión) y los dobles de una misma acción no cuentan', () => {
		const filas = [
			...racha('198.51.100.1', 'ARTEX', 3000, MINIMO_HUECOS),
			/* Una hora después, otra racha: el hueco entre las dos no cuenta. */
			...racha('198.51.100.1', 'ARTEX', 3000, MINIMO_HUECOS, T0 + 3_600_000),
			/* Un doble a 10 ms. */
			{ ip: '198.51.100.1', atacante: 'ARTEX', cuando: new Date(T0 + 10).toISOString() }
		];
		const [a] = ritmoPorAgente(filas);
		expect(a.huecos).toBe(2 * MINIMO_HUECOS);
		expect(a.mediana).toBe(3);
	});

	it('con pocos huecos no da cifra; la dirección sin nombre va aparte', () => {
		const r = ritmoPorAgente([
			...racha('192.0.2.1', null, 1000, 3),
			...racha('192.0.2.2', null, 1000, 2)
		]);
		expect(r).toEqual([
			{ nombre: 'Unnamed AI agent', direcciones: 2, huecos: 5, p25: null, mediana: null, p75: null }
		]);
	});

	it('cuartiles con huecos distintos', () => {
		const filas: FilaRitmo[] = [];
		let t = T0;
		for (let i = 0; i <= 40; i++) {
			filas.push({ ip: '203.0.113.5', atacante: 'PentAGI', cuando: new Date(t).toISOString() });
			t += i % 2 ? 1000 : 5000;
		}
		const [a] = ritmoPorAgente(filas);
		expect(a.p25).toBe(1);
		expect(a.p75).toBe(5);
		expect(a.mediana).toBe(3);
	});
});

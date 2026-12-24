// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import type { IndicadorSubida } from '@sugardaddy/canal';
import { BYTES_POR_LOTE, INDICADORES_POR_LOTE, lotesDeIndicadores } from './lotes-indicadores';

const ind = (n: number, extra = 0): IndicadorSubida =>
	({
		valor: `198.51.${Math.floor(n / 250)}.${n % 250}`,
		clase: 'ip',
		tipo: 'contenedor',
		modulos: ['cowrie', 'rdp'],
		primeraVez: '2026-11-28T05:00:00.000Z',
		eventos: 3,
		conexion: 'tcp',
		...(extra ? { tecnicas: Array.from({ length: extra }, (_, i) => `T${1000 + i}`) } : {})
	}) as IndicadorSubida;

const peso = (l: IndicadorSubida[]) =>
	Buffer.byteLength(JSON.stringify({ indicadores: l }), 'utf8');

describe('lotesDeIndicadores', () => {
	it('sin nada, sin lotes', () => {
		expect(lotesDeIndicadores([])).toEqual({ lotes: [], descartados: 0 });
	});

	it('el atasco de KEBAPS: miles de indicadores salen en lotes que el panel acepta', () => {
		const muchos = Array.from({ length: 12_000 }, (_, i) => ind(i, i % 7));
		const { lotes, descartados } = lotesDeIndicadores(muchos);
		expect(descartados).toBe(0);
		expect(lotes.flat()).toEqual(muchos);
		for (const l of lotes) {
			expect(l.length).toBeLessThanOrEqual(INDICADORES_POR_LOTE);
			expect(peso(l)).toBeLessThanOrEqual(BYTES_POR_LOTE);
		}
		/* El panel corta a 64 KiB: con margen. */
		expect(Math.max(...lotes.map(peso))).toBeLessThan(64 * 1024);
	});

	it('cuenta también el tope de 500 por subida', () => {
		const { lotes } = lotesDeIndicadores(
			Array.from({ length: 1001 }, (_, i) => ind(i)),
			10_000_000
		);
		expect(lotes.map((l) => l.length)).toEqual([500, 500, 1]);
	});

	it('uno que solo ya no cabe se descarta y no atasca a los demás', () => {
		const { lotes, descartados } = lotesDeIndicadores([ind(1), ind(2, 5000), ind(3)], 2000);
		expect(descartados).toBe(1);
		expect(lotes.flat().map((i) => i.valor)).toEqual([ind(1).valor, ind(3).valor]);
	});
});

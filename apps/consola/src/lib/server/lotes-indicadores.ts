// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los indicadores que se suben al panel, en lotes que el panel acepta enteros. El panel
 * corta cada petición de un nodo a 64 KiB (413 si pasa) y de cada subida se queda con
 * los primeros MAXIMO_SUBIDA (500): el resto lo descartaba en silencio. Antes todo lo
 * pendiente iba en una sola petición: tras un pico (o un corte), pasaba de 64 KiB, el
 * panel la rechazaba, la marca no avanzaba y la siguiente era aún mayor. Así se quedó
 * KEBAPS sin compartir nada desde el 2026-11-28 y el mapa público, sin datos.
 *
 * Puro: lo usa canal.ts y lo prueban sus pruebas.
 */
import type { IndicadorSubida } from '@sugardaddy/canal';

/* Por debajo de los 64 KiB del panel, con sitio para el sobre ({"indicadores":[…]}). */
export const BYTES_POR_LOTE = 56 * 1024;
/* MAXIMO_SUBIDA del panel (apps/central/src/lib/server/inteligencia.ts). */
export const INDICADORES_POR_LOTE = 500;

const bytes = (x: unknown) => Buffer.byteLength(JSON.stringify(x), 'utf8');

/*
 * Los lotes, en orden. Un indicador que solo ya no cabe (no debería: sus listas van
 * acotadas) se queda fuera y se cuenta en `descartados`, para no atascar a los demás.
 */
export function lotesDeIndicadores(
	indicadores: IndicadorSubida[],
	maxBytes = BYTES_POR_LOTE,
	maxN = INDICADORES_POR_LOTE
): { lotes: IndicadorSubida[][]; descartados: number } {
	const lotes: IndicadorSubida[][] = [];
	let actual: IndicadorSubida[] = [];
	/* El sobre: {"indicadores":[]} */
	const SOBRE = bytes({ indicadores: [] });
	let tamano = SOBRE;
	let descartados = 0;
	for (const i of indicadores) {
		const b = bytes(i) + 1; /* la coma */
		if (SOBRE + b > maxBytes) {
			descartados++;
			continue;
		}
		if (actual.length && (tamano + b > maxBytes || actual.length >= maxN)) {
			lotes.push(actual);
			actual = [];
			tamano = SOBRE;
		}
		actual.push(i);
		tamano += b;
	}
	if (actual.length) lotes.push(actual);
	return { lotes, descartados };
}

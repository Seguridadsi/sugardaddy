// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El ritmo de ráfagas y pausas que Unit 42 midió en agentes de ataque con IA (punto del
 * Radar de IA ofensiva del 2026-11-30, docs/pendientes.md): rachas de 1 a 14 peticiones
 * a un segundo más o menos una de otra, y entre racha y racha una pausa de 25 a 31 s (el
 * modelo «lee y decide»). Es una pista de CONDUCTA: no dice qué producto es, ni siquiera
 * que sea una IA, y nunca se usa para ponerle nombre a nada.
 *
 * Junto a ritmo-agentes.ts, que mide el hueco entre acciones de los agentes ya reconocidos
 * por otra vía; este mira UNA dirección y busca la forma, sin saber quién es.
 *
 * Lo que NO debe saltar (pruebas en ritmo-rafagas.spec.ts):
 *  - un escáner constante (una petición cada segundo, o más deprisa): no tiene pausas;
 *  - una persona: sus huecos no caen en la pausa ni en el segundo;
 *  - una monitorización periódica (una comprobación cada 30 s, con o sin varias seguidas):
 *    sus rachas miden siempre lo mismo y sus pausas, lo mismo al segundo.
 * Las dos condiciones que las separan de verdad son que las rachas cambian de tamaño y que
 * las pausas no son idénticas.
 *
 * Pura: recibe los instantes (ms) de los eventos de una dirección.
 */

/* Hueco dentro de una racha: «un segundo más o menos». */
export const HUECO_RACHA_MAXIMO_S = 3;
export const HUECO_RACHA_MEDIANA_S: [number, number] = [0.5, 2];
/* La pausa de Unit 42 es de 25 a 31 s; un segundo de margen a cada lado por el reloj de los eventos. */
export const PAUSA_MINIMA_S = 24;
export const PAUSA_MAXIMA_S = 32;
export const RACHA_MAXIMA = 14;
/* Pausas necesarias para que el ritmo cuente: 4 pausas son 5 rachas. */
export const MINIMO_PAUSAS = 4;
/* Dos eventos con menos de esto son la misma acción vista dos veces (como en ritmo-agentes.ts). */
const MISMA_ACCION_MS = 50;
/* Las pausas de una máquina de reloj miden todas lo mismo: el rango mínimo que se pide. */
export const RANGO_PAUSAS_MINIMO_S = 1.5;
/* Cuántos huecos (de todos) pueden caer fuera de «dentro de racha» y «pausa»: el resto es otro ritmo. */
export const MINIMO_ENCAJE = 0.85;

export type RitmoRafagas = {
	rafagas: number;
	/* Cuántas peticiones tuvo cada racha, en orden. */
	tamanos: number[];
	/* Las pausas entre rachas, en segundos. */
	pausas: number[];
	/* Mediana del hueco dentro de las rachas con más de una petición, en segundos. */
	huecoMediano: number;
};

function mediana(v: number[]): number {
	const o = [...v].sort((a, b) => a - b);
	const m = o.length >> 1;
	return o.length % 2 ? o[m] : (o[m - 1] + o[m]) / 2;
}

export function ritmoDeRafagas(instantes: number[]): RitmoRafagas | null {
	const t = instantes.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
	/* La misma acción vista dos veces cuenta una. */
	const unicos: number[] = [];
	for (const x of t) if (!unicos.length || x - unicos.at(-1)! >= MISMA_ACCION_MS) unicos.push(x);
	if (unicos.length < MINIMO_PAUSAS + 1) return null;

	const tamanos: number[] = [];
	const pausas: number[] = [];
	const dentro: number[] = [];
	let racha = 1;
	let encajan = 0;
	const huecos = unicos.length - 1;
	for (let i = 1; i < unicos.length; i++) {
		const g = (unicos[i] - unicos[i - 1]) / 1000;
		if (g <= HUECO_RACHA_MAXIMO_S) {
			racha++;
			dentro.push(g);
			encajan++;
		} else {
			/* Un hueco que no es ni «dentro» ni «pausa» corta la racha, pero no cuenta como pausa. */
			tamanos.push(racha);
			racha = 1;
			if (g >= PAUSA_MINIMA_S && g <= PAUSA_MAXIMA_S) {
				pausas.push(g);
				encajan++;
			}
		}
	}
	tamanos.push(racha);

	if (pausas.length < MINIMO_PAUSAS) return null;
	if (encajan / huecos < MINIMO_ENCAJE) return null;
	if (tamanos.some((n) => n > RACHA_MAXIMA)) return null;
	/* Con rachas de una sola petición es un latido cada 30 s, no un modelo que ráfaga. */
	if (tamanos.filter((n) => n >= 2).length * 2 < tamanos.length) return null;
	/* Rachas siempre del mismo tamaño y pausas clavadas: una tarea programada. */
	if (new Set(tamanos).size < 2) return null;
	if (Math.max(...pausas) - Math.min(...pausas) < RANGO_PAUSAS_MINIMO_S) return null;
	const huecoMediano = mediana(dentro);
	if (huecoMediano < HUECO_RACHA_MEDIANA_S[0] || huecoMediano > HUECO_RACHA_MEDIANA_S[1])
		return null;
	return { rafagas: tamanos.length, tamanos, pausas, huecoMediano };
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El ritmo de cada agente de IA (idea 13 de docs/diseno/artexpot-nebusec.md): cuánto
 * tarda entre una acción y la siguiente. En el estudio de NebuSec, el mismo agente
 * con DeepSeek iba 3-4 veces más rápido que con GPT: el ritmo podría delatar la
 * familia del modelo que hay detrás. Su muestra es pequeña, así que aquí solo se
 * MIDE, por agente, sin decir ningún modelo: si con datos de verdad salen grupos
 * claros, se verá aquí antes de afirmar nada.
 *
 * Cuenta el hueco entre dos eventos seguidos de la misma dirección dentro de una
 * racha (menos de HUECO_MAXIMO): una pausa más larga es otra sesión, no el tiempo
 * de pensar. Los huecos de menos de HUECO_MINIMO son la misma acción vista dos
 * veces (una petición que da dos eventos) y no cuentan.
 *
 * Puro (sin base): lo usa la pestaña «AI agents» de Reports y sus pruebas.
 */

export type FilaRitmo = { ip: string; cuando: string; atacante: string | null };

export type RitmoAgente = {
	nombre: string;
	direcciones: number;
	huecos: number;
	/* Segundos entre acciones: cuartil bajo, mediana y cuartil alto. Null con pocos huecos. */
	p25: number | null;
	mediana: number | null;
	p75: number | null;
};

export const HUECO_MINIMO_MS = 50;
export const HUECO_MAXIMO_MS = 5 * 60_000;
/* Con menos huecos no se da cifra: no dice nada. */
export const MINIMO_HUECOS = 20;
const SIN_NOMBRE = 'Unnamed AI agent';

function cuantil(ordenados: number[], q: number): number {
	const i = (ordenados.length - 1) * q;
	const a = Math.floor(i);
	const b = Math.ceil(i);
	return ordenados[a] + (ordenados[b] - ordenados[a]) * (i - a);
}

const redondo = (ms: number) => Math.round(ms / 100) / 10;

export function ritmoPorAgente(filas: FilaRitmo[]): RitmoAgente[] {
	/* Por dirección: sus momentos y el nombre que más lleva. */
	const porIp = new Map<string, { t: number[]; nombres: Map<string, number> }>();
	for (const f of filas) {
		const t = Date.parse(f.cuando);
		if (!f.ip || !Number.isFinite(t)) continue;
		let d = porIp.get(f.ip);
		if (!d) porIp.set(f.ip, (d = { t: [], nombres: new Map() }));
		d.t.push(t);
		if (f.atacante) d.nombres.set(f.atacante, (d.nombres.get(f.atacante) ?? 0) + 1);
	}
	const porAgente = new Map<string, { direcciones: number; huecos: number[] }>();
	for (const d of porIp.values()) {
		const nombre = d.nombres.size
			? [...d.nombres].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0]
			: SIN_NOMBRE;
		let a = porAgente.get(nombre);
		if (!a) porAgente.set(nombre, (a = { direcciones: 0, huecos: [] }));
		a.direcciones++;
		d.t.sort((x, y) => x - y);
		for (let i = 1; i < d.t.length; i++) {
			const h = d.t[i] - d.t[i - 1];
			if (h >= HUECO_MINIMO_MS && h <= HUECO_MAXIMO_MS) a.huecos.push(h);
		}
	}
	return [...porAgente]
		.map(([nombre, a]) => {
			const o = a.huecos.sort((x, y) => x - y);
			const hay = o.length >= MINIMO_HUECOS;
			return {
				nombre,
				direcciones: a.direcciones,
				huecos: o.length,
				p25: hay ? redondo(cuantil(o, 0.25)) : null,
				mediana: hay ? redondo(cuantil(o, 0.5)) : null,
				p75: hay ? redondo(cuantil(o, 0.75)) : null
			};
		})
		.sort((a, b) => b.huecos - a.huecos || a.nombre.localeCompare(b.nombre));
}

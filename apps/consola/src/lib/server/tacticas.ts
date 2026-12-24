// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las tácticas de MITRE ATT&CK de lo que ha pasado en el nodo (/attack): la matriz
 * (cuántos eventos y direcciones en cada táctica, y quiénes) y el flujo
 * país → trampa → tipo de evento → táctica. Cada evento cae en su fase con la misma
 * regla que la película del ataque (lib/pelicula.ts, faseDe), así las dos dicen lo mismo.
 *
 * Se agrupa en SQL por lo que decide la fase (trampa, acción, eventid, resultado y la
 * clase de alerta) y por IP, y se cuenta aquí. Ni el canario ni las pruebas ni los
 * escáneres conocidos: son ataques.
 */
import { lineaJson } from './linea-json';
import { and, desc, eq, gte, isNull, sql } from 'drizzle-orm';
import { FASES, faseDe, PREFIJO_SECRETO, type IdFase } from '#lib/pelicula.ts';
import { db, schema as s } from './db';
import { geo } from './geo';

export const PERIODOS_TACTICAS = { '24h': 1, '7d': 7, '30d': 30 } as const;
export type PeriodoTacticas = keyof typeof PERIODOS_TACTICAS;
/* Los grupos más grandes bastan para dibujar; con más, el mapa no cambia. */
const MAX_GRUPOS = 20_000;
/* En el flujo, cuántos de cada columna antes de juntar el resto en «Other». */
const POR_COLUMNA = 6;
const MAX_IPS_CELDA = 50;

export type CeldaTactica = {
	fase: IdFase;
	nombre: string;
	tactica: string;
	eventos: number;
	ips: number;
};
export type IpDeTactica = { ip: string; eventos: number; pais: string | null };
export type NodoFlujo = { id: string; columna: number; nombre: string; eventos: number };
export type EnlaceFlujo = { de: string; a: string; eventos: number };

export type Tacticas = {
	dias: number;
	total: number;
	sinFase: number;
	matriz: CeldaTactica[];
	ipsDe: Partial<Record<IdFase, IpDeTactica[]>>;
	flujo: { nodos: NodoFlujo[]; enlaces: EnlaceFlujo[] };
	recortado: boolean;
};

export async function tacticas(periodo: PeriodoTacticas, ahora = Date.now()): Promise<Tacticas> {
	const dias = PERIODOS_TACTICAS[periodo];
	const e = s.eventos;
	const eventid = sql<string>`coalesce(${lineaJson(e.linea)} #>> '{detalle,eventid}', '')`;
	const resultado = sql<string>`coalesce(${lineaJson(e.linea)} #>> '{detalle,resultado}', '')`;
	/* De la alerta solo importa si es de una cadena o de un secreto marcado (faseDe). */
	const alerta = sql<string | null>`case when ${e.alerta} like 'Chain step %' then 'Chain step '
		when ${e.alerta} like ${PREFIJO_SECRETO + '%'} then ${PREFIJO_SECRETO} end`;
	const filas = await db
		.select({
			ip: e.ip,
			trampa: e.trampa,
			nombre: sql<string>`coalesce(${s.trampas.nombre}, ${e.trampa})`,
			modulo: e.modulo,
			tipo: e.tipo,
			accion: e.accion,
			eventid,
			resultado,
			alerta,
			n: sql<number>`count(*)::int`
		})
		.from(e)
		.leftJoin(s.trampas, eq(s.trampas.id, e.trampa))
		.where(
			and(
				gte(e.cuando, new Date(ahora - dias * 86_400_000)),
				eq(e.canario, false),
				eq(e.prueba, false),
				isNull(e.escaner)
			)
		)
		/* Por posición: la alerta lleva parámetros y Postgres no ve igual la de select y group by. */
		.groupBy(sql`1, 2, 3, 4, 5, 6, 7, 8, 9`)
		.orderBy(desc(sql`count(*)`))
		.limit(MAX_GRUPOS);

	const porFase = new Map<IdFase, { eventos: number; ips: Map<string, number> }>();
	type Fila = { pais: string; trampa: string; tipo: string; fase: IdFase; n: number };
	const conFase: Fila[] = [];
	let total = 0;
	let sinFase = 0;
	for (const f of filas) {
		total += f.n;
		const fase = faseDe({
			cuando: '',
			trampa: { id: f.trampa, modulo: f.modulo },
			accion: f.accion,
			severidad: 'baja',
			detalle: { eventid: f.eventid, resultado: f.resultado },
			alerta: f.alerta
		});
		if (!fase) {
			sinFase += f.n;
			continue;
		}
		const c = porFase.get(fase) ?? { eventos: 0, ips: new Map() };
		c.eventos += f.n;
		if (f.ip) c.ips.set(f.ip, (c.ips.get(f.ip) ?? 0) + f.n);
		porFase.set(fase, c);
		conFase.push({
			pais: (f.ip ? geo(f.ip)?.pais : null) ?? '??',
			trampa: f.nombre,
			tipo: f.tipo,
			fase,
			n: f.n
		});
	}

	const matriz = FASES.map((x) => ({
		fase: x.id,
		nombre: x.nombre,
		tactica: x.tactica,
		eventos: porFase.get(x.id)?.eventos ?? 0,
		ips: porFase.get(x.id)?.ips.size ?? 0
	}));
	const ipsDe: Tacticas['ipsDe'] = {};
	for (const [fase, c] of porFase)
		ipsDe[fase] = [...c.ips]
			.sort((a, b) => b[1] - a[1])
			.slice(0, MAX_IPS_CELDA)
			.map(([ip, eventos]) => ({ ip, eventos, pais: geo(ip)?.pais ?? null }));

	return {
		dias,
		total,
		sinFase,
		matriz,
		ipsDe,
		flujo: flujo(conFase),
		recortado: filas.length >= MAX_GRUPOS
	};
}

/*
 * El flujo en cuatro columnas. En cada una se quedan los POR_COLUMNA más grandes y el
 * resto va a «Other»; los enlaces se suman entre columnas vecinas.
 */
export function flujo(
	filas: { pais: string; trampa: string; tipo: string; fase: IdFase; n: number }[]
) {
	const columnas = ['pais', 'trampa', 'tipo', 'fase'] as const;
	const nombreFase = new Map(FASES.map((f) => [f.id, f.nombre]));
	const mantener = columnas.map((col) => {
		const suma = new Map<string, number>();
		for (const f of filas) suma.set(f[col], (suma.get(f[col]) ?? 0) + f.n);
		return new Set(
			[...suma]
				.sort((a, b) => b[1] - a[1])
				.slice(0, col === 'fase' ? 99 : POR_COLUMNA)
				.map(([k]) => k)
		);
	});
	const clave = (i: number, v: string) => `${i}:${mantener[i].has(v) ? v : '·other'}`;
	const nodos = new Map<string, NodoFlujo>();
	const enlaces = new Map<string, EnlaceFlujo>();
	for (const f of filas) {
		const ids = columnas.map((col, i) => clave(i, f[col]));
		ids.forEach((id, i) => {
			const v = id.slice(id.indexOf(':') + 1);
			const nombre =
				v === '·other' ? 'Other' : i === 0 ? v : i === 3 ? (nombreFase.get(v as IdFase) ?? v) : v;
			const n = nodos.get(id) ?? { id, columna: i, nombre, eventos: 0 };
			n.eventos += f.n;
			nodos.set(id, n);
		});
		for (let i = 0; i < ids.length - 1; i++) {
			const k = `${ids[i]}>${ids[i + 1]}`;
			const x = enlaces.get(k) ?? { de: ids[i], a: ids[i + 1], eventos: 0 };
			x.eventos += f.n;
			enlaces.set(k, x);
		}
	}
	return {
		nodos: [...nodos.values()].sort((a, b) => a.columna - b.columna || b.eventos - a.eventos),
		enlaces: [...enlaces.values()]
	};
}

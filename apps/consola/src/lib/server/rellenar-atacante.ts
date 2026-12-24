// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Rellena eventos.atacante_clase y eventos.atacante en los eventos de antes de la
 * migración 0076, que se guardaron sin ellos (docs/diseno/agentes-ataque-threatdefence.md,
 * punto 9). Lo mismo que hace la consola al recibir (columnasAtacante, de quienEs), sobre
 * el detalle de la línea guardada. Sin esto, esos eventos no cuentan en los agentes de IA
 * de Inicio ni salen con el filtro por atacante; las salidas ya lo calculan al enviar.
 *
 * NO corre solo: es el guion aparte de herramientas/rellenar-atacante.ts, a mano y si se
 * quiere. Por defecto solo cuenta (`aplicar: false`). Va por lotes ordenados por id y
 * nunca pisa lo que ya tiene atacante. La línea firmada no se toca: es una pista sacada
 * del detalle, que escribió el atacante.
 *
 * Recibe el cliente de `postgres` (y no el db de la consola) para que el guion lo use sin
 * SvelteKit. Se puede repetir: lo que ya tiene clase no se vuelve a leer, y lo que no
 * reconoce quienEs se queda en null, como al recibir.
 */
import type { Sql } from 'postgres';
import { columnasAtacante } from '../atacante';

export type OpcionesRelleno = {
	/* false: solo cuenta lo que pondría. */
	aplicar: boolean;
	/* Eventos por lote (y por transacción). */
	lote?: number;
	/* Solo los recibidos antes de esta fecha (p. ej., cuando se aplicó la 0076). */
	hasta?: Date;
	/* Solo los de ese sensor. */
	sensor?: string;
	/* Tope de eventos leídos en total, para ir por partes en una base grande. */
	maximo?: number;
};

export type ResultadoRelleno = {
	leidos: number;
	/* Con atacante reconocido (escritos, si `aplicar`). */
	reconocidos: number;
	escritos: number;
	/* Los de clase «ia», por nombre: lo que empezará a contar en Inicio. */
	agentesIa: Record<string, number>;
	/* Líneas que no se pudieron leer: se dejan como están. */
	ilegibles: number;
};

const LOTE = 500;

/* El detalle de la línea; null si no trae; undefined si la línea no es JSON. */
function detalleDe(linea: string): Record<string, unknown> | null | undefined {
	try {
		const d = (JSON.parse(linea) as { detalle?: unknown })?.detalle;
		return d && typeof d === 'object' && !Array.isArray(d) ? (d as Record<string, unknown>) : null;
	} catch {
		return undefined;
	}
}

export async function rellenarAtacante(sql: Sql, o: OpcionesRelleno): Promise<ResultadoRelleno> {
	const lote = Math.max(1, Math.min(o.lote ?? LOTE, 5000));
	const r: ResultadoRelleno = {
		leidos: 0,
		reconocidos: 0,
		escritos: 0,
		agentesIa: {},
		ilegibles: 0
	};
	/* Por id: el siguiente lote empieza donde acabó el anterior, haya escrito o no. */
	let ultimo = '00000000-0000-0000-0000-000000000000';
	for (;;) {
		const resto = o.maximo === undefined ? lote : Math.min(lote, o.maximo - r.leidos);
		if (resto <= 0) break;
		const filas = await sql<{ id: string; linea: string }[]>`
			select id, linea from eventos
			where atacante_clase is null and atacante is null and id > ${ultimo}
				${o.hasta ? sql`and recibido < ${o.hasta}` : sql``}
				${o.sensor ? sql`and sensor = ${o.sensor}` : sql``}
			order by id
			limit ${resto}`;
		if (!filas.length) break;
		ultimo = filas[filas.length - 1].id;
		r.leidos += filas.length;
		const cambios: { id: string; clase: string; nombre: string }[] = [];
		for (const f of filas) {
			const detalle = detalleDe(f.linea);
			if (detalle === undefined) {
				r.ilegibles++;
				continue;
			}
			const a = columnasAtacante(detalle);
			if (!a.atacanteClase || !a.atacante) continue;
			r.reconocidos++;
			if (a.atacanteClase === 'ia') r.agentesIa[a.atacante] = (r.agentesIa[a.atacante] ?? 0) + 1;
			cambios.push({ id: f.id, clase: a.atacanteClase, nombre: a.atacante });
		}
		if (o.aplicar && cambios.length)
			await sql.begin(async (tx) => {
				for (const c of cambios) {
					const hechos = await tx`
						update eventos set atacante_clase = ${c.clase}, atacante = ${c.nombre}
						where id = ${c.id} and atacante_clase is null and atacante is null`;
					r.escritos += hechos.count;
				}
			});
		if (filas.length < resto) break;
	}
	return r;
}

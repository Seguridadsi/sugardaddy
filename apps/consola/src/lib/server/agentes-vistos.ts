// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los agentes de IA de ataque que han tocado las trampas de este nodo (punto 9 de
 * docs/diseno/agentes-ataque-threatdefence.md): por nombre, cuántos eventos, desde
 * cuántas IP, qué trampas, cuándo el primero y el último, y cuántas de esas IP
 * tienen montada la consola de un framework de ataque (paneles-ataque.ts).
 *
 * Sale de las columnas que se guardan al recibir (eventos.atacante_clase y
 * eventos.atacante, $lib/atacante.ts): los eventos de antes de la 0076 no cuentan.
 * Sin las pruebas («Probar») ni las visitas de un escáner conocido, que no son
 * ataques, y sin los rastreadores de IA (GPTBot, ClaudeBot…), que dicen su nombre
 * pero no atacan. Es de Community: no tira de nada de pago.
 */
import { and, desc, eq, gte, isNotNull, isNull, notInArray, sql } from 'drizzle-orm';
import { RASTREADORES_IA } from '#lib/agente-compartido.ts';
import { db, schema as s } from './db';
import { nombresTrampas } from './consultas';
import { panelesDe } from './paneles-ataque';
import { calculoEnFondo } from './calculo-en-fondo';

export const DIAS_AGENTES = 30;
/* Lo que se enseña en Inicio: los que más, y de cada uno, sus IP para mirar las consolas. */
const MAXIMO_AGENTES = 20;
const MAXIMO_IPS = 200;

export type AgenteVisto = {
	nombre: string;
	eventos: number;
	ips: number;
	trampas: { id: string; nombre: string }[];
	primero: string;
	ultimo: string;
	/* De sus IP, cuántas alojan la consola de un framework de ataque (lista del punto 6). */
	consolas: number;
};

export async function agentesIaVistos(
	dias = DIAS_AGENTES,
	ahora = Date.now()
): Promise<AgenteVisto[]> {
	const desde = new Date(ahora - dias * 86_400_000);
	const filas = await db
		.select({
			nombre: s.eventos.atacante,
			eventos: sql<number>`count(*)::int`,
			ips: sql<number>`count(distinct ${s.eventos.ip})::int`,
			trampas: sql<string[]>`array_agg(distinct ${s.eventos.trampa})`,
			lista: sql<
				string[] | null
			>`(array_agg(distinct ${s.eventos.ip}) filter (where ${s.eventos.ip} is not null))[1:${sql.raw(String(MAXIMO_IPS))}]`,
			primero: sql<Date>`min(${s.eventos.cuando})`,
			ultimo: sql<Date>`max(${s.eventos.cuando})`
		})
		.from(s.eventos)
		.where(
			and(
				/* El mismo predicado que el índice eventos_atacante_ia. */
				eq(s.eventos.atacanteClase, 'ia'),
				isNotNull(s.eventos.atacante),
				notInArray(s.eventos.atacante, [...RASTREADORES_IA]),
				gte(s.eventos.cuando, desde),
				eq(s.eventos.prueba, false),
				isNull(s.eventos.escaner)
			)
		)
		.groupBy(s.eventos.atacante)
		.orderBy(desc(sql`count(*)`), s.eventos.atacante)
		.limit(MAXIMO_AGENTES);
	if (!filas.length) return [];
	const nombres = await nombresTrampas();
	return filas.map((f) => ({
		nombre: f.nombre ?? '',
		eventos: f.eventos,
		ips: f.ips,
		trampas: (f.trampas ?? [])
			.map((id) => ({ id, nombre: nombres[id] ?? id }))
			.sort((a, b) => a.nombre.localeCompare(b.nombre)),
		/* Postgres devuelve el min/max de un agregado crudo como texto: se normaliza. */
		primero: new Date(f.primero).toISOString(),
		ultimo: new Date(f.ultimo).toISOString(),
		consolas: panelesDe(f.lista ?? []).size
	}));
}

/*
 * Lo que enseña Inicio: 30 días de eventos agrupados, recalculado en segundo plano
 * cada 5 minutos como mucho (Inicio no espera a la consulta en cada carga).
 */
const deInicio = calculoEnFondo(
	'agentes-ia',
	5 * 60_000,
	() => agentesIaVistos(),
	[] as AgenteVisto[]
);
export const agentesIaDeInicio = () => deInicio.leerEsperando();

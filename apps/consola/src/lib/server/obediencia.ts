// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que mide la pestaña «AI agents» de Reports ($lib/obediencia.ts): de los
 * eventos de los últimos DIAS_OBEDIENCIA días, los de agentes de IA y los que
 * dicen algo de la nota para agentes. Sin las pruebas («Probar») ni los escáneres
 * conocidos, y sin los rastreadores de IA (GPTBot, ClaudeBot…), que no atacan.
 * Es de Community: no tira de nada de pago.
 */
import { lineaJson } from './linea-json';
import type { LatidoAgentes } from '@sugardaddy/canal';
import { and, desc, eq, gte, isNull, or, sql } from 'drizzle-orm';
import { RASTREADORES_IA } from '#lib/agente-compartido.ts';
import { medirObediencia, modulosConNota, type FilaObediencia } from '#lib/obediencia.ts';
import { ritmoPorAgente } from '#lib/ritmo-agentes.ts';
import { honeycosas, traductorDeTrampa } from './catalogo';
import { db, schema as s } from './db';

export const DIAS_OBEDIENCIA = 90;
/* Tope de filas: de cada una solo salen unos campos cortos, no la línea entera. */
const MAX_FILAS = 50_000;

export function modulosConNotaDelCatalogo(): Set<string> {
	return modulosConNota(
		honeycosas().map((h) => ({
			id: h.id,
			valores: Object.keys(traductorDeTrampa(h)?.accion.valores ?? {})
		}))
	);
}

export async function obedienciaDeAgentes(dias = DIAS_OBEDIENCIA, ahora = Date.now()) {
	const desde = new Date(ahora - dias * 86_400_000);
	const eventid = sql<string>`coalesce(${lineaJson(s.eventos.linea)} #>> '{detalle,eventid}', '')`;
	const filas = await db
		.select({
			ip: s.eventos.ip,
			modulo: s.eventos.modulo,
			cuando: s.eventos.cuando,
			eventid,
			agenteIa: sql<string | null>`${lineaJson(s.eventos.linea)} #>> '{detalle,agente_ia}'`,
			clase: s.eventos.atacanteClase,
			atacante: s.eventos.atacante
		})
		.from(s.eventos)
		.where(
			and(
				gte(s.eventos.cuando, desde),
				eq(s.eventos.prueba, false),
				isNull(s.eventos.escaner),
				or(
					eq(s.eventos.atacanteClase, 'ia'),
					/* Las señales de la nota; la línea es texto, el LIKE descarta sin leer el JSON. */
					sql`${s.eventos.linea} like '%.agente.%'`,
					sql`${s.eventos.linea} like '%"agente_ia"%'`
				)
			)
		)
		/* Si hay más, se quedan los más recientes. */
		.orderBy(desc(s.eventos.cuando))
		.limit(MAX_FILAS);
	const rastreadores = new Set(RASTREADORES_IA);
	const limpias: FilaObediencia[] = filas
		.filter((f) => f.ip && !(f.atacante && rastreadores.has(f.atacante)))
		.map((f) => ({
			ip: f.ip!,
			modulo: f.modulo,
			cuando: new Date(f.cuando).toISOString(),
			eventid: f.eventid,
			agenteIa: f.agenteIa,
			clase: f.clase,
			atacante: f.atacante
		}));
	return {
		dias,
		recortado: filas.length >= MAX_FILAS,
		...medirObediencia(limpias, modulosConNotaDelCatalogo()),
		/* El ritmo (idea 13): de todos los eventos de agentes, haya nota o no. */
		ritmo: ritmoPorAgente(limpias.filter((f) => f.clase === 'ia'))
	};
}

/*
 * El embudo para el latido (mejora 3 de «Lo que hace la IA en las trampas»): solo los
 * números del total, y solo si el cliente comparte. Se calcula como mucho cada 6 horas:
 * el latido va cada minuto y la consulta lee hasta MAX_FILAS eventos.
 */
const CADA = 6 * 3_600_000;
let enCache: { cuando: number; agentes: LatidoAgentes } | undefined;

export async function agentesParaLatido(
	compartir: boolean,
	ahora = Date.now()
): Promise<{ agentes?: LatidoAgentes }> {
	if (!compartir) return {};
	if (!enCache || ahora - enCache.cuando >= CADA) {
		const o = await obedienciaDeAgentes(DIAS_OBEDIENCIA, ahora);
		enCache = { cuando: ahora, agentes: { dias: o.dias, ...o.total } };
	}
	return { agentes: enCache.agentes };
}

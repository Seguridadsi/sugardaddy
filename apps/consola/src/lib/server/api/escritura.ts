// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que puede escribir un token con el alcance «write» (tokens.ts), por la API REST y
 * por el MCP: poner o quitar el triaje de un evento (fijarTriaje / quitarTriaje), con
 * las mismas funciones, validación y auditoría que la consola. Y NADA MÁS: ni silenciar
 * orígenes, ni parar o cambiar trampas o sensores, ni cambiar ajustes, ni desplegar (eso
 * pasa por la petición del MCP guiado que aprueba una persona, peticiones.ts). El triaje
 * de la API nunca pisa ni quita el que pone el propio nodo. Cada escritura cuenta en su
 * freno (LIMITE_ESCRITURAS_POR_MINUTO por token) y queda en la auditoría con su token.
 */
import { auditar, fijarTriaje, quitarTriaje, type EstadoTriaje } from '../consultas';
import { db, schema as s } from '../db';
import { eq } from 'drizzle-orm';
import { LIMITE_ESCRITURAS_POR_MINUTO, frenoEscritura, type ContextoApi } from './tokens';
import { alcancesDe, deAlcance, permite, type Herramienta } from './herramientas';

export const ACCIONES = ['set_triage', 'clear_triage'] as const;
export type AccionEscritura = (typeof ACCIONES)[number];

/* El triaje de la API y el de la consola. */
export const TRIAJE_API = ['reviewed', 'false_positive', 'interesting'] as const;
export type TriajeApi = (typeof TRIAJE_API)[number];
const DE_TRIAJE_API: Record<TriajeApi, EstadoTriaje> = {
	reviewed: 'revisado',
	false_positive: 'falso-positivo',
	interesting: 'interesante'
};
export const MAX_NOTA = 2000;

/*
 * El triaje que pone el propio nodo (pentest.ts, origenes.ts, triaje-auto.ts):
 * aparta eventos de los incidentes o de la inteligencia por una decisión de una
 * persona en la consola (una ventana de pentest, un origen conocido, una regla).
 * La API no lo pisa ni lo quita.
 */
export const TRIAJE_DEL_NODO = ['modo pentest', 'origen conocido', 'triaje automático'];

export type Entrada =
	| { accion: 'set_triage'; evento: string; estado: TriajeApi; nota?: string }
	| { accion: 'clear_triage'; evento: string };

/* La herramienta del MCP que corresponde a cada acción (la misma por REST). */
const HERRAMIENTA_DE: Record<Entrada['accion'], Herramienta> = {
	set_triage: 'triage_event',
	clear_triage: 'triage_event'
};

export type ResultadoEscritura =
	| { ok: true; datos: Record<string, unknown> }
	| { ok: false; estado: 400 | 403 | 404 | 409 | 429; codigo: string; mensaje: string };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const mal = (estado: 400 | 403 | 404 | 409 | 429, codigo: string, mensaje: string) =>
	({ ok: false, estado, codigo, mensaje }) as const;

/* Una escritura, de principio a fin: alcance, freno, la función de la consola y la auditoría. */
export async function escribir(ctx: ContextoApi, e: Entrada): Promise<ResultadoEscritura> {
	/* La ruta ya pidió el alcance al autenticar; el MCP solo ofrece estas herramientas con él. Otra vez, por si acaso. */
	const h = HERRAMIENTA_DE[e.accion];
	if (!deAlcance(ctx.alcance).includes(h))
		return mal(
			403,
			'insufficient_scope',
			`This token lacks the ${alcancesDe(h).join(' or ')} scope.`
		);
	/* Y la herramienta de esta acción, si el token lleva lista (herramientas.ts). */
	if (!permite(ctx, h))
		return mal(403, 'tool_not_allowed', `This token is not allowed to use ${h}.`);
	if (!frenoEscritura.pasa(ctx.tokenId))
		return mal(
			429,
			'rate_limited',
			`Write rate limit reached (${LIMITE_ESCRITURAS_POR_MINUTO} writes per minute per token).`
		);
	const objetivo = { evento: e.evento };
	let resultado = 'error';
	try {
		const r = await hacer(ctx, e);
		resultado = r.ok ? 'ok' : r.codigo;
		return r;
	} finally {
		/* También si la escritura revienta a medias: lo intentó este token. */
		await auditar(ctx.quien, 'API write', {
			token: ctx.tokenId,
			accion: e.accion,
			...objetivo,
			resultado
		});
	}
}

async function hacer(ctx: ContextoApi, e: Entrada): Promise<ResultadoEscritura> {
	switch (e.accion) {
		case 'set_triage':
		case 'clear_triage': {
			if (!UUID.test(e.evento)) return mal(404, 'not_found', 'Event not found.');
			if (e.accion === 'set_triage' && e.nota !== undefined && e.nota.length > MAX_NOTA)
				return mal(400, 'invalid_parameter', `The note can have up to ${MAX_NOTA} characters.`);
			const [ev] = await db
				.select({ id: s.eventos.id })
				.from(s.eventos)
				.where(eq(s.eventos.id, e.evento));
			if (!ev) return mal(404, 'not_found', 'Event not found.');
			const [ya] = await db
				.select({ quien: s.triaje.quien })
				.from(s.triaje)
				.where(eq(s.triaje.evento, e.evento));
			if (ya && TRIAJE_DEL_NODO.includes(ya.quien))
				return mal(
					409,
					'conflict',
					`This event was triaged by the node itself (${ya.quien}): only a person can change that in the console.`
				);
			if (e.accion === 'clear_triage') {
				await quitarTriaje(ctx.autor, e.evento);
				return { ok: true, datos: { event_id: e.evento, triage: null } };
			}
			const ok = await fijarTriaje(
				ctx.autor,
				e.evento,
				DE_TRIAJE_API[e.estado],
				e.nota ?? null,
				'api'
			);
			if (!ok) return mal(404, 'not_found', 'Event not found.');
			return {
				ok: true,
				datos: {
					event_id: e.evento,
					triage: {
						status: e.estado,
						via: 'api',
						untrusted: { by: ctx.autor, note: e.nota?.trim() || null }
					}
				}
			};
		}
	}
}

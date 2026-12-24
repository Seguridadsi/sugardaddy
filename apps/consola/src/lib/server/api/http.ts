// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El marco de cada respuesta de la API pública v1: autenticar el token,
 * contestar en JSON con su versión, y dejar el uso en la auditoría.
 *
 * Errores siempre con la misma forma ({ error: { code, message } }) y nunca con
 * detalles de dentro: el motivo de un rechazo se queda en la auditoría.
 */
import type { RequestEvent } from '@sveltejs/kit';
import { QUIENES_API, type QuienApi } from '#lib/filtro-quien.ts';
import {
	MAX_EVENTOS,
	SEVERIDADES_API,
	VERSION_API,
	type FiltroColocaciones,
	type FiltroEventos,
	type SeveridadApi
} from './recursos';
import {
	LIMITE_ESCRITURAS_POR_MINUTO,
	auditarUso,
	autenticar,
	frenoEscritura,
	type Alcance,
	type ContextoApi,
	type FalloApi
} from './tokens';
import { escribir, type Entrada } from './escritura';
import { normalizarIp } from '../buscar-ip';
import { herramientaDeRuta, permite } from './herramientas';
import { textoSinTokensCebo } from '../cebo-enmascarado';
import type { FiltroEstadisticas } from './investigar';

const CABECERAS = {
	'content-type': 'application/json; charset=utf-8',
	/* Nada de esto se guarda en una caché intermedia: son datos del cliente. */
	'cache-control': 'no-store',
	'sugardaddy-api-version': VERSION_API
};

export class ErrorPeticion extends Error {
	constructor(
		readonly estado: 400 | 403 | 404 | 409,
		readonly codigo: string,
		mensaje: string
	) {
		super(mensaje);
	}
}

/* Ninguna ruta de baliza sale entera, venga de donde venga en el cuerpo (cebo-enmascarado.ts). */
export const json = (cuerpo: unknown, estado = 200, extra: Record<string, string> = {}) =>
	new Response(textoSinTokensCebo(JSON.stringify(cuerpo)), {
		status: estado,
		headers: { ...CABECERAS, ...extra }
	});

export const errorJson = (
	estado: number,
	codigo: string,
	mensaje: string,
	extra: Record<string, string> = {}
) => json({ error: { code: codigo, message: mensaje } }, estado, extra);

export function respuestaFallo(f: FalloApi) {
	const extra: Record<string, string> = {};
	if (f.estado === 401)
		extra['www-authenticate'] = 'Bearer realm="sugardaddy", error="invalid_token"';
	if (f.estado === 403)
		extra['www-authenticate'] = 'Bearer realm="sugardaddy", error="insufficient_scope"';
	if (f.reintentar) extra['retry-after'] = String(f.reintentar);
	return errorJson(f.estado, f.codigo, f.mensaje, extra);
}

/*
 * La IP del cliente, como la mira el resto de la consola (hooks.server.ts,
 * acceso.ts): getClientAddress, que en el nodo toma la que pone Caddy
 * (ADDRESS_HEADER y XFF_DEPTH=1 en compose.yml: la última de X-Forwarded-For,
 * nunca la que escribe el cliente), normalizada.
 *
 * Una X-Forwarded-For que no pone Caddy no llega aquí: hooks.server.ts la
 * rechaza mirando el otro extremo de la conexión (proxy-caddy.ts).
 */
export const ipDe = (event: Pick<RequestEvent, 'getClientAddress'>) => {
	try {
		return normalizarIp(event.getClientAddress());
	} catch {
		return null;
	}
};

/*
 * Si el token llega a esta ruta con su lista de herramientas (herramientas.ts):
 * cada ruta cuenta como su herramienta del MCP. Una ruta sin equivalente se
 * niega a un token con lista (falla cerrado); el índice vale siempre.
 */
export function rutaNoPermitida(ctx: ContextoApi, ruta: string): Response | null {
	if (!ctx.herramientas) return null;
	const h = herramientaDeRuta(ruta);
	if (h === 'indice' || (h && permite(ctx, h))) return null;
	return errorJson(
		403,
		'tool_not_allowed',
		h
			? `This token is not allowed to use ${h}, the tool this resource belongs to.`
			: 'This token is limited to some tools and cannot use this resource.',
		{ 'www-authenticate': 'Bearer realm="sugardaddy", error="insufficient_scope"' }
	);
}

/*
 * Una ruta GET de la API: `hacer` devuelve los datos (o null si no existe) y
 * aquí se envuelven en { api_version, data }.
 */
export async function servir(
	event: Pick<RequestEvent, 'request' | 'url' | 'getClientAddress'>,
	hacer: (ctx: ContextoApi) => Promise<unknown>
): Promise<Response> {
	const ip = ipDe(event);
	const a = await autenticar(event.request, 'read', ip);
	if (!a.ok) return respuestaFallo(a.fallo);
	let r: Response;
	const no = rutaNoPermitida(a.ctx, event.url.pathname);
	if (no) r = no;
	else
		try {
			const data = await hacer(a.ctx);
			r =
				data === null
					? errorJson(404, 'not_found', 'Not found.')
					: json({ api_version: VERSION_API, data });
		} catch (e) {
			if (!(e instanceof ErrorPeticion)) {
				console.error('[api]', e);
				r = errorJson(500, 'internal_error', 'Internal error.');
			} else r = errorJson(e.estado, e.codigo, e.message);
		}
	auditarUso(a.ctx, {
		via: 'api',
		recurso: `${event.request.method} ${event.url.pathname}${event.url.search}`.slice(0, 300),
		estado: r.status,
		ip
	});
	return r;
}

/* Lo más que se lee del cuerpo de una escritura: una nota y poco más. */
export const MAX_CUERPO_ESCRITURA = 8 * 1024;

/*
 * El cuerpo, leído a trozos y cortado al pasar del tope: un cuerpo «chunked»
 * no trae Content-Length y request.text() lo leería entero en memoria.
 */
export async function textoConTope(request: Request, tope: number): Promise<string> {
	if (!request.body) return '';
	const lector = request.body.getReader();
	const trozos: Uint8Array[] = [];
	let n = 0;
	for (;;) {
		const { done, value } = await lector.read();
		if (done) break;
		n += value.byteLength;
		if (n > tope) {
			await lector.cancel().catch(() => {});
			throw new ErrorPeticion(400, 'body_too_large', 'Request body too large.');
		}
		trozos.push(value);
	}
	const todo = new Uint8Array(n);
	let i = 0;
	for (const t of trozos) {
		todo.set(t, i);
		i += t.byteLength;
	}
	return new TextDecoder().decode(todo);
}

/*
 * El cuerpo JSON de una escritura: un objeto con solo los campos que se dicen,
 * de tipo texto. Sin cuerpo vale como {} (atender, cerrar o reabrir no llevan
 * nada obligatorio). Un campo de más, un tipo que no es o un cuerpo que no es
 * JSON: 400, no se ignora.
 */
export async function leerCuerpo(
	request: Request,
	permitidos: readonly string[]
): Promise<Record<string, string>> {
	const largo = Number(request.headers.get('content-length') ?? 0);
	if (largo > MAX_CUERPO_ESCRITURA)
		throw new ErrorPeticion(400, 'body_too_large', 'Request body too large.');
	const texto = await textoConTope(request, MAX_CUERPO_ESCRITURA);
	if (!texto.trim()) return {};
	const tipo = (request.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
	if (tipo !== 'application/json')
		throw new ErrorPeticion(400, 'invalid_body', 'Send the body as application/json.');
	let x: unknown;
	try {
		x = JSON.parse(texto);
	} catch {
		throw new ErrorPeticion(400, 'invalid_body', 'The body is not valid JSON.');
	}
	if (!x || typeof x !== 'object' || Array.isArray(x))
		throw new ErrorPeticion(400, 'invalid_body', 'The body must be a JSON object.');
	const r: Record<string, string> = {};
	for (const [k, v] of Object.entries(x)) {
		if (!permitidos.includes(k))
			throw new ErrorPeticion(
				400,
				'unknown_field',
				permitidos.length
					? `Unknown field "${k.slice(0, 40)}". Allowed: ${permitidos.join(', ')}.`
					: `Unknown field "${k.slice(0, 40)}": this request takes no fields.`
			);
		if (typeof v !== 'string')
			throw new ErrorPeticion(400, 'invalid_parameter', `${k} must be a string.`);
		r[k] = v;
	}
	return r;
}

/*
 * Una ruta que escribe (escritura.ts): token con alcance «write», cuerpo JSON
 * con solo sus campos, la escritura y la auditoría del uso. `armar` traduce el
 * cuerpo a la entrada de la escritura (y lanza ErrorPeticion si falta algo).
 */
export async function servirEscritura(
	event: Pick<RequestEvent, 'request' | 'url' | 'getClientAddress'>,
	permitidos: readonly string[],
	armar: (cuerpo: Record<string, string>) => Entrada,
	/* Los alcances que valen para esta ruta; uno basta. */
	alcance: Alcance | readonly Alcance[] = 'write'
): Promise<Response> {
	const ip = ipDe(event);
	const a = await autenticar(event.request, alcance, ip);
	if (!a.ok) return respuestaFallo(a.fallo);
	let r: Response;
	const no = rutaNoPermitida(a.ctx, event.url.pathname);
	if (no) r = no;
	else
		try {
			const e = armar(await leerCuerpo(event.request, permitidos));
			const x = await escribir(a.ctx, e);
			r = x.ok
				? json({ api_version: VERSION_API, data: x.datos })
				: errorJson(x.estado, x.codigo, x.mensaje, x.estado === 429 ? { 'retry-after': '60' } : {});
		} catch (e) {
			if (!(e instanceof ErrorPeticion)) {
				console.error('[api]', e);
				r = errorJson(500, 'internal_error', 'Internal error.');
			} else r = errorJson(e.estado, e.codigo, e.message);
		}
	auditarUso(a.ctx, {
		via: 'api',
		recurso: `${event.request.method} ${event.url.pathname}`.slice(0, 300),
		estado: r.status,
		ip
	});
	return r;
}

const fecha = (q: URLSearchParams, k: string): Date | undefined => {
	const v = q.get(k);
	if (v === null) return undefined;
	const d = new Date(v);
	if (!/^\d{4}-\d{2}-\d{2}/.test(v) || Number.isNaN(d.getTime()))
		throw new ErrorPeticion(400, 'invalid_parameter', `${k} must be an ISO 8601 date.`);
	return d;
};

/* Los filtros de /events (contrato de eventos v1), validados como los de /alerts. */
export function leerFiltroEventos(q: URLSearchParams): FiltroEventos {
	const f: FiltroEventos = {};
	const sev = q.get('min_severity');
	if (sev !== null) {
		if (!(SEVERIDADES_API as readonly string[]).includes(sev))
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				`min_severity must be one of ${SEVERIDADES_API.join(', ')}.`
			);
		f.minSeverity = sev as SeveridadApi;
	}
	f.since = fecha(q, 'since');
	f.until = fecha(q, 'until');
	const decoy = q.get('decoy');
	if (decoy !== null) {
		if (!/^[a-z0-9][a-z0-9._-]{0,199}$/i.test(decoy))
			throw new ErrorPeticion(400, 'invalid_parameter', 'decoy must be a decoy id.');
		f.decoy = decoy;
	}
	const attacker = q.get('attacker');
	if (attacker !== null) {
		if (!(QUIENES_API as readonly string[]).includes(attacker))
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				`attacker must be one of ${QUIENES_API.join(', ')}.`
			);
		f.attacker = attacker as QuienApi;
	}
	const benign = q.get('include_benign');
	if (benign !== null) {
		if (benign !== 'true' && benign !== 'false')
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				'include_benign must be "true" or "false".'
			);
		f.includeBenign = benign === 'true';
	}
	const limit = q.get('limit');
	if (limit !== null) {
		const n = Number(limit);
		if (!Number.isInteger(n) || n < 1 || n > MAX_EVENTOS)
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				`limit must be an integer from 1 to ${MAX_EVENTOS}.`
			);
		f.limit = n;
	}
	return f;
}

/* Los filtros de /placements: ?decoy=<id>&state=open|closed. */
export function leerFiltroColocaciones(q: URLSearchParams): FiltroColocaciones {
	const f: FiltroColocaciones = {};
	const decoy = q.get('decoy');
	if (decoy !== null) {
		if (!/^[a-z0-9][a-z0-9._-]{0,199}$/i.test(decoy))
			throw new ErrorPeticion(400, 'invalid_parameter', 'decoy must be a decoy id.');
		f.decoy = decoy;
	}
	const state = q.get('state');
	if (state !== null) {
		if (state !== 'open' && state !== 'closed')
			throw new ErrorPeticion(400, 'invalid_parameter', 'state must be "open" or "closed".');
		f.state = state;
	}
	return f;
}

/* Los filtros de /stats: ?since=<ISO>&until=<ISO>&decoy=<id>&include_benign=true|false. */
export function leerFiltroEstadisticas(q: URLSearchParams): FiltroEstadisticas {
	const f: FiltroEstadisticas = { since: fecha(q, 'since'), until: fecha(q, 'until') };
	const decoy = q.get('decoy');
	if (decoy !== null) {
		if (!/^[a-z0-9][a-z0-9._-]{0,199}$/i.test(decoy))
			throw new ErrorPeticion(400, 'invalid_parameter', 'decoy must be a decoy id.');
		f.decoy = decoy;
	}
	const benign = q.get('include_benign');
	if (benign !== null) {
		if (benign !== 'true' && benign !== 'false')
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				'include_benign must be "true" or "false".'
			);
		f.includeBenign = benign === 'true';
	}
	return f;
}

/* Lo que devuelve { error } (un parámetro que no vale) es un 400 con su motivo. */
export function sinError<T>(x: T | { error: string }): T {
	if (x && typeof x === 'object' && 'error' in x)
		throw new ErrorPeticion(400, 'invalid_parameter', x.error);
	return x as T;
}

/*
 * Una ruta que no es de las de siempre (la app móvil, movil.ts): elige su
 * alcance y su código de respuesta (201 al crear, 204 sin cuerpo al borrar).
 * Una escritura cuenta también en el freno de escrituras del token, como las de
 * escritura.ts. El uso queda en la auditoría igual que con servir.
 */
export async function servirCon(
	event: Pick<RequestEvent, 'request' | 'url' | 'getClientAddress'>,
	alcance: 'read' | 'write',
	/* Una Response se sirve tal cual: un fichero, que no va en { api_version, data } (pasos.ts). */
	hacer: (ctx: ContextoApi) => Promise<{ estado: 200 | 201 | 204; data?: unknown } | Response>
): Promise<Response> {
	const ip = ipDe(event);
	const a = await autenticar(event.request, alcance, ip);
	if (!a.ok) return respuestaFallo(a.fallo);
	let r: Response;
	/* Un token con lista de herramientas no llega aquí: estas rutas no son de ninguna (herramientas.ts). */
	const no = rutaNoPermitida(a.ctx, event.url.pathname);
	if (no) r = no;
	else
		try {
			if (alcance === 'write' && !frenoEscritura.pasa(a.ctx.tokenId))
				r = errorJson(
					429,
					'rate_limited',
					`Write rate limit reached (${LIMITE_ESCRITURAS_POR_MINUTO} writes per minute per token).`,
					{ 'retry-after': '60' }
				);
			else {
				const x = await hacer(a.ctx);
				r =
					x instanceof Response
						? x
						: x.estado === 204
							? new Response(null, {
									status: 204,
									headers: { 'cache-control': 'no-store', 'sugardaddy-api-version': VERSION_API }
								})
							: json({ api_version: VERSION_API, data: x.data }, x.estado);
			}
		} catch (e) {
			if (!(e instanceof ErrorPeticion)) {
				console.error('[api]', e);
				r = errorJson(500, 'internal_error', 'Internal error.');
			} else r = errorJson(e.estado, e.codigo, e.message);
		}
	auditarUso(a.ctx, {
		via: 'api',
		recurso: `${event.request.method} ${event.url.pathname}`.slice(0, 300),
		estado: r.status,
		ip
	});
	return r;
}

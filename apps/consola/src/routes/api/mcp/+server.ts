// SPDX-License-Identifier: AGPL-3.0-only
/*
 * MCP de control de solo lectura (lib/server/api/mcp.ts), autenticado con un
 * token de la API. Solo POST: sin sesiones ni flujo SSE abierto, GET y DELETE
 * contestan 405 como pide la especificación para un servidor sin estado.
 */
import { env } from '#lib/server/entorno.ts';
import { errorJson, ipDe, respuestaFallo, textoConTope } from '#lib/server/api/http.ts';
import { atenderMcp } from '#lib/server/api/mcp.ts';
import { auditarUso, autenticar } from '#lib/server/api/tokens.ts';

const MAX_CUERPO_MCP = 64 * 1024;

/* Qué se pidió, para la auditoría: el método JSON-RPC y, si es una herramienta, cuál. */
function queSePide(cuerpo: unknown): string {
	const x = cuerpo as { method?: unknown; params?: { name?: unknown } };
	const metodo = typeof x?.method === 'string' ? x.method.slice(0, 60) : '?';
	return metodo === 'tools/call' && typeof x.params?.name === 'string'
		? `${metodo} ${x.params.name.slice(0, 60)}`
		: metodo;
}

const errorRpc = (estado: number, codigo: number, mensaje: string) =>
	new Response(
		JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: codigo, message: mensaje } }),
		{
			status: estado,
			headers: { 'content-type': 'application/json', 'cache-control': 'no-store' }
		}
	);

export const POST = async (event) => {
	const ip = ipDe(event);
	const a = await autenticar(event.request, 'read', ip);
	if (!a.ok) return respuestaFallo(a.fallo);
	/*
	 * El cuerpo se lee aquí una vez, con tope, antes que el transporte: hace falta
	 * para rechazar los lotes y para la auditoría.
	 */
	const largo = Number(event.request.headers.get('content-length') ?? 0);
	if (largo > MAX_CUERPO_MCP) return errorRpc(413, -32600, 'Request body too large.');
	/* A trozos y con tope: un cuerpo «chunked» no trae Content-Length. */
	let texto: string;
	try {
		texto = await textoConTope(event.request, MAX_CUERPO_MCP);
	} catch {
		return errorRpc(413, -32600, 'Request body too large.');
	}
	let cuerpo: unknown;
	try {
		cuerpo = JSON.parse(texto);
	} catch {
		return errorRpc(400, -32700, 'Parse error: the body is not JSON.');
	}
	/*
	 * Sin lotes: la especificación 2025-06-18 los quitó, y con ellos un solo POST
	 * (una sola cuenta del límite por token) podía llevar cien llamadas.
	 */
	if (Array.isArray(cuerpo))
		return errorRpc(
			400,
			-32600,
			'Batch requests are not supported: send one JSON-RPC message per request.'
		);
	const que = queSePide(cuerpo);
	const r = await atenderMcp(event.request, cuerpo, env.SUGARDADDY_VERSION ?? '0.0.0', a.ctx);
	r.headers.set('cache-control', 'no-store');
	/* Los avisos sueltos del protocolo (notifications/initialized) no piden nada: no son un uso. */
	if (!que.startsWith('notifications/'))
		auditarUso(a.ctx, { via: 'mcp', recurso: que, estado: r.status, ip });
	return r;
};

const noHay = () =>
	errorJson(405, 'method_not_allowed', 'This MCP server is stateless: use POST.', {
		allow: 'POST'
	});
export const GET = noHay;
export const DELETE = noHay;

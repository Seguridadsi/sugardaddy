// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Desplegar por la API REST, para quien automatiza sin un agente de IA (un
 * script, una pipeline). Es la misma puerta que el MCP, no otra más ancha:
 *
 * - POST /api/v1/deployments/validate  = draft_deployment  (alcance «read»):
 *   comprueba el borrador entero como lo haría la consola y no escribe nada.
 * - POST /api/v1/deployments           = deploy_decoys     (alcance «deploy»):
 *   solo un token personal que caduca, con el mismo freno, las mismas
 *   comprobaciones, el alta normal y la misma línea de auditoría
 *   («API decoys deployed», severidad alta) con el motivo.
 *
 * Cuerpo JSON: { items: [...], reason }, con las mismas piezas que el MCP
 * (pieza-entrada.ts). Sin esto, automatizar el alta obligaba a sesiones de
 * consola con segundo factor: la API v1 solo leía y probaba.
 */
import type { RequestEvent } from '@sveltejs/kit';
import { z } from 'zod';
import { MAX_PIEZAS_BORRADOR, armarBorrador, piezaApi } from './guiado';
import { MAX_MOTIVO } from './peticiones';
import { desplegarDirecto, resumenDespliegue } from './desplegar';
import { PIEZA } from './pieza-entrada';
import {
	errorJson,
	ipDe,
	json,
	respuestaFallo,
	rutaNoPermitida,
	textoConTope,
	ErrorPeticion
} from './http';
import { VERSION_API } from './recursos';
import { auditarUso, autenticar } from './tokens';

/* Diez trampas con todos sus ajustes caben de sobra. */
const MAX_CUERPO = 64 * 1024;

const CUERPO_VALIDAR = z.strictObject({
	items: z.array(PIEZA).min(1).max(MAX_PIEZAS_BORRADOR)
});
const CUERPO_DESPLEGAR = z.strictObject({
	items: z.array(PIEZA).min(1).max(MAX_PIEZAS_BORRADOR),
	reason: z.string().min(1).max(MAX_MOTIVO)
});

async function leerJson<T>(request: Request, esquema: z.ZodType<T>): Promise<T> {
	const largo = Number(request.headers.get('content-length') ?? 0);
	if (largo > MAX_CUERPO) throw new ErrorPeticion(400, 'body_too_large', 'Request body too large.');
	const texto = await textoConTope(request, MAX_CUERPO);
	const tipo = (request.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
	if (tipo !== 'application/json')
		throw new ErrorPeticion(400, 'invalid_body', 'Send the body as application/json.');
	let x: unknown;
	try {
		x = JSON.parse(texto);
	} catch {
		throw new ErrorPeticion(400, 'invalid_body', 'The body is not valid JSON.');
	}
	const r = esquema.safeParse(x);
	if (!r.success) {
		const p = r.error.issues[0];
		throw new ErrorPeticion(
			400,
			'invalid_body',
			`${p?.path.join('.') || 'body'}: ${p?.message ?? 'not valid'}.`.slice(0, 300)
		);
	}
	return r.data;
}

export async function servirDespliegue(
	event: Pick<RequestEvent, 'request' | 'url' | 'getClientAddress'>,
	modo: 'validar' | 'desplegar'
): Promise<Response> {
	const ip = ipDe(event);
	const a = await autenticar(event.request, modo === 'validar' ? 'read' : 'deploy', ip);
	if (!a.ok) return respuestaFallo(a.fallo);
	let r: Response;
	const no = rutaNoPermitida(a.ctx, event.url.pathname);
	if (no) r = no;
	else
		try {
			if (modo === 'validar') {
				const { items } = await leerJson(event.request, CUERPO_VALIDAR);
				const b = await armarBorrador(items);
				r = b.ok
					? json({ api_version: VERSION_API, data: { valid: true, items: b.piezas.map(piezaApi) } })
					: json({ api_version: VERSION_API, data: { valid: false, errors: b.errores } }, 422);
			} else {
				const { items, reason } = await leerJson(event.request, CUERPO_DESPLEGAR);
				const x = await desplegarDirecto(a.ctx, { piezas: items, motivo: reason });
				if (!x.ok)
					r = json(
						{
							error: {
								code: x.errores ? 'invalid_draft' : 'deploy_refused',
								message: x.error,
								...(x.errores ? { errors: x.errores } : {})
							}
						},
						x.errores ? 422 : /rate limit/i.test(x.error) ? 429 : 403,
						/rate limit/i.test(x.error) ? { 'retry-after': '60' } : {}
					);
				else {
					const d = resumenDespliegue(x);
					r = json({ api_version: VERSION_API, data: d }, d.status === 'failed' ? 422 : 200);
				}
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

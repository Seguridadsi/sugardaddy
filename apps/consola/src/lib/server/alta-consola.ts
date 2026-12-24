// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El alta de una trampa tal como la hace la consola: el formulario de
 * /decoys/new/[modulo] y, en Cloud, la aprobación de una petición del MCP
 * guiado (lib/server/api/peticiones.ts) pasan por aquí. Así aprobar lo que
 * pidió un agente no es un camino nuevo: el módulo tiene que estar en la
 * suscripción y en la licencia, el identificador libre, los parámetros
 * cumplir el esquema del módulo y, al guardar, decide el elector (darDeAlta).
 */
import { motivo, validarParametros } from '@sugardaddy/contrato';
import type { Honeycosa } from '@sugardaddy/contrato';
import { SIN_IDENTIFICADOR, identificador } from '#lib/identificador.ts';
import { darDeAlta, puertosLibresEn, type FalloAlta } from './alta';
import { coberturaLicencia } from './candado';
import { trampasAutorizadas } from './catalogo';
import { existeTrampa } from './consultas';
import { propuestasDeAlta } from './identidad';

export type ModuloParaAlta =
	{ ok: true; h: Honeycosa } | { ok: false; estado: 403 | 404; error: string };

/*
 * El módulo, si hoy se puede poner: autorizado para este cliente, cubierto por
 * su licencia (una de pago sin licencia se quedaría en espera: ni se pone) y
 * con alguna vía.
 */
export async function moduloParaAlta(id: string): Promise<ModuloParaAlta> {
	const h = (await trampasAutorizadas()).find((x) => x.id === id);
	if (!h)
		return {
			ok: false,
			estado: 404,
			error: 'That module is not in the catalog or is not authorized for this customer.'
		};
	const licencia = (await coberturaLicencia())(h.id);
	if (licencia !== 'cubierta') return { ok: false, estado: 403, error: motivo(licencia).texto };
	if (!h.vias.length)
		return { ok: false, estado: 404, error: 'This honeypot has no way to be deployed yet.' };
	return { ok: true, h };
}

/* Lo que llega del formulario (o de una petición aprobada): todo texto, como en un formulario. */
export type PedidoAlta = {
	id: string;
	nombre: string;
	destino: string;
	via?: string;
	/* La dirección de la máquina en la que se publica; vacía, en todas. */
	escucha: string;
	valores: Record<string, string>;
	plantilla?: string;
	/* A qué receptor de balizas apunta un documento; vacío, el de serie. */
	receptor?: string;
};

export type PedidoValido = {
	id: string;
	nombre: string;
	destino: string;
	via?: string;
	escucha: string | null;
	parametros: Record<string, unknown>;
	plantilla?: string;
	receptor?: string;
};

/*
 * Las comprobaciones del formulario antes del elector: identificador libre,
 * nombre, destino y parámetros contra el esquema del módulo. Devuelve el id
 * ya normalizado y los parámetros tal como los deja el esquema.
 */
export async function comprobarPedido(
	h: Honeycosa,
	p: PedidoAlta
): Promise<{ ok: true; valor: PedidoValido } | { ok: false; id: string; errores: string[] }> {
	const nombre = p.nombre.trim();
	const id = identificador(p.id, nombre);
	const errores: string[] = [];
	if (!id) errores.push(SIN_IDENTIFICADOR);
	else if (await existeTrampa(id))
		errores.push('Identifier: a honeypot with that name already exists');
	if (!nombre) errores.push('Display name: required');
	if (!p.destino) errores.push('Target: choose where to deploy it');
	const valores = await conDefectos(h, p);
	const v = validarParametros(h.parametros, valores);
	if (!v.ok) errores.push(...v.errores);
	if (!v.ok || errores.length) return { ok: false, id, errores };
	/* El puerto que no se indicó y que choca en ese destino: uno libre, no el del módulo. */
	if (p.destino) {
		const libres = await puertosLibresEn(h, p.destino, v.valor, p.via, p.escucha.trim() || null);
		for (const [k, n] of Object.entries(libres)) if (!Object.hasOwn(p.valores, k)) v.valor[k] = n;
	}
	return {
		ok: true,
		valor: {
			id,
			nombre,
			destino: p.destino,
			...(p.via ? { via: p.via } : {}),
			escucha: p.escucha.trim() || null,
			parametros: v.valor,
			...(p.plantilla ? { plantilla: p.plantilla } : {}),
			...(p.receptor ? { receptor: p.receptor } : {})
		}
	};
}

/*
 * Lo que el formulario manda siempre y un guion o la API no: los parámetros que
 * el módulo propone por su cuenta (x-aleatorio: la semilla de WireGuard, el
 * usuario y el token canario; y los nombres del dominio del cliente) y los
 * textos opcionales sin valor por defecto, que valen vacíos. Solo lo que no
 * se indicó: lo que el cliente escribe, tal cual.
 */
export async function conDefectos(h: Honeycosa, p: PedidoAlta): Promise<Record<string, string>> {
	const valores = { ...p.valores };
	const props = h.parametros.properties as Record<
		string,
		{ type?: string; default?: unknown; pattern?: string; minLength?: number; enum?: unknown[] }
	>;
	const propuestas = p.destino ? await propuestasDeAlta(h, p.destino) : {};
	for (const [k, def] of Object.entries(props)) {
		if (Object.hasOwn(valores, k)) continue;
		if (Object.hasOwn(propuestas, k)) valores[k] = propuestas[k];
		else if (def.type === 'string' && def.default === undefined && admiteVacio(def))
			valores[k] = '';
	}
	return valores;
}

/* Si el texto vacío cumple el parámetro (patrón, longitud mínima y opciones). */
function admiteVacio(def: { pattern?: string; minLength?: number; enum?: unknown[] }): boolean {
	if ((def.minLength ?? 0) > 0) return false;
	if (def.enum && !def.enum.includes('')) return false;
	try {
		return def.pattern === undefined || new RegExp(def.pattern, 'u').test('');
	} catch {
		return false;
	}
}

/* Comprobar y guardar con el elector: lo mismo que pulsar «Deploy» en el formulario. */
export async function altaDeConsola(
	quien: string,
	h: Honeycosa,
	p: PedidoAlta
): Promise<'creada' | 'con-pasos' | (FalloAlta & { id: string })> {
	const c = await comprobarPedido(h, p);
	if (!c.ok) return { id: c.id, errores: c.errores, motivos: [] };
	const r = await darDeAlta(quien, { honeycosa: h, ...c.valor });
	return typeof r === 'string' ? r : { ...r, id: c.valor.id };
}

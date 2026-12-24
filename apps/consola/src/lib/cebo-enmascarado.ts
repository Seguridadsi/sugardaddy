// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Ninguna salida hacia un agente lleva cadenas cebo (honeytokens §3.1, mejora 14).
 *
 * El evento de una baliza guarda su token (campo «token») y la ruta /b/<token> en el
 * detalle. Si el cliente mete esos tokens en el gancho o el DLP de su pasarela de IA,
 * el agente de su SOC se bloquearía al leer su propio evento por el MCP, la API o el
 * SIEM; y quien leyera el token desde ahí podría hacer sonar la baliza a propósito.
 * Por eso lo que sale de la consola hacia fuera lleva el token recortado a sus cuatro
 * últimos caracteres: basta para cruzarlo con la consola, que sí lo enseña entero,
 * y no vuelve a activar nada.
 *
 * Sin base de datos ni dependencias, para que también lo use el navegador (quién es,
 * en quien-es.ts). Se usa en la API (recursos.ts) y en las salidas
 * (salidas/trabajador.ts).
 */

/* Todas las URL de baliza son …/b/<token> (balizas.ts); el sellado empieza por «k» y es base64url. */
const RUTA_BALIZA = /\/b\/([A-Za-z0-9_~.-]{6,})/g;
export const CAMPOS_TOKEN = new Set(['token', 'tokenBaliza', 'token_baliza']);
const PROFUNDIDAD = 8;

export const tokenRecortado = (t: string): string => (t.length > 8 ? `…${t.slice(-4)}` : '…');

export const textoSinTokensCebo = (texto: string): string =>
	texto.includes('/b/')
		? texto.replace(RUTA_BALIZA, (_, t: string) => `/b/${tokenRecortado(t)}`)
		: texto;

/* El mismo valor, con los tokens de baliza recortados en cualquier nivel. No cambia el original. */
export function sinTokensCebo<T>(valor: T, profundidad = 0): T {
	if (typeof valor === 'string') return textoSinTokensCebo(valor) as T;
	if (!valor || typeof valor !== 'object' || profundidad > PROFUNDIDAD) return valor;
	if (Array.isArray(valor)) return valor.map((v) => sinTokensCebo(v, profundidad + 1)) as T;
	const r: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(valor as Record<string, unknown>))
		r[k] =
			CAMPOS_TOKEN.has(k) && typeof v === 'string'
				? tokenRecortado(v)
				: sinTokensCebo(v, profundidad + 1);
	return r as T;
}

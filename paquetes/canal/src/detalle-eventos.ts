// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El detalle de los eventos que un nodo sube al panel si lo enciende en Settings
 * («Share full event detail with SeguridadSI», ajuste `compartir-detalle`, apagado de
 * serie). Es el segundo canal de la inteligencia: el primero (indicadores.ts) sube solo
 * IPs agregadas; este, cada evento con su contenido (ruta, prompt, user-agent…) para el
 * mapa de ataques privado del panel (/intelligence/attacks). El panel solo lo acepta de
 * los clientes que son de SeguridadSI (SD_MAPA_PROPIOS); a los demás les contesta 403.
 *
 * Nunca va la contraseña ni el sobre de credenciales: solo su máscara. La línea ya lleva
 * las credenciales enmascaradas por la consola (credenciales-protegidas.ts); aquí además
 * se tapa cualquier campo que por su nombre parezca un secreto, a cualquier profundidad,
 * y lo que vaya tras «Bearer» o «Basic» en cualquier texto. Lo usan los dos lados: la
 * consola al subir y el panel al recibir, por si llega de una consola anterior.
 */

/* Lo que sube el nodo por cada evento (POST /api/nodo/detalle, { eventos: [...] }). */
export type DetalleEvento = {
	id: string;
	cuando: string;
	trampa: string;
	modulo: string;
	tipo: string;
	accion: string;
	severidad: 'baja' | 'media' | 'alta' | 'critica';
	ip: string;
	usuario: string | null;
	conexionEstablecida: boolean;
	contrasenaMascara: string | null;
	alerta: string | null;
	escaner: string | null;
	quienClase: string | null;
	quienNombre: string | null;
	agente: string | null;
	/* El país del sensor remoto que lo vio (por la IP con la que llega a la consola); si falta, el panel pone el de la consola. */
	paisSensor: string | null;
	/* La línea JSON del evento, enmascarada y recortada (lineaCompartible). */
	linea: Record<string, unknown> | null;
};

/* Tope de la línea de cada evento, en bytes de su JSON. */
export const MAXIMO_LINEA_DETALLE = 8 * 1024;
/* Lotes que el panel acepta enteros: como mucho 200 eventos y 256 KiB por petición. */
export const DETALLE_POR_LOTE = 200;
export const BYTES_POR_LOTE_DETALLE = 256 * 1024;
/* Como mucho, cuántos eventos se leen y suben en cada vuelta del canal. */
export const DETALLE_POR_VUELTA = 2000;
/* Lo que acepta el panel por petición: por encima, 400. */
export const DETALLE_MAXIMO_PETICION = 500;

/*
 * Nombres de campo que son un secreto, por trozos del nombre (api_key → api, key;
 * clientSecret → client, secret): así no cae «monkey» y sí «x-api-key» o «AccessToken».
 */
const TROZOS_SECRETOS = new Set([
	'password',
	'passwd',
	'pass',
	'pwd',
	'contrasena',
	'clave',
	'key',
	'apikey',
	'token',
	'secret',
	'secreto',
	'authorization',
	'auth',
	'bearer',
	'cookie',
	'credencial',
	'credential',
	'credentials',
	'privatekey'
]);

export function esNombreSecreto(nombre: string): boolean {
	const trozos = nombre
		.replace(/([a-z0-9])([A-Z])/g, '$1_$2')
		.toLowerCase()
		.split(/[^a-z0-9]+/)
		.filter(Boolean);
	return trozos.some((t) => TROZOS_SECRETOS.has(t)) || TROZOS_SECRETOS.has(trozos.join(''));
}

/* Lo que se pone en lugar de un secreto que no es texto (una lista, un objeto, un número). */
export const SECRETO_OCULTO = '[hidden]';

/*
 * La máscara de un secreto: los 4 primeros y los 4 últimos caracteres si es largo (12 o
 * más; con menos, enseñar 8 sería casi todo) y asteriscos en medio, como mucho 16.
 * Lo que ya viene enmascarado por la consola (lleva «*» o «…», o es [encrypted]) se deja.
 */
export function mascaraSecreto(v: string): string {
	if (!v) return v;
	if (/[*…]/.test(v) || v === '[encrypted]' || v === SECRETO_OCULTO) return v;
	const letras = [...v];
	const n = letras.length;
	if (n < 12) return '*'.repeat(Math.min(n, 16));
	return `${letras.slice(0, 4).join('')}${'*'.repeat(Math.min(n - 8, 16))}${letras.slice(-4).join('')}`;
}

/* «Bearer xxx» o «Basic xxx» dentro de cualquier texto (una cabecera copiada en otro campo). */
const ESQUEMA_AUTH = /\b(Bearer|Basic|Token)(\s+)([A-Za-z0-9._~+/=-]{8,})/gi;

const taparTexto = (t: string) =>
	t.replace(
		ESQUEMA_AUTH,
		(_x, esquema: string, sp: string, v: string) => esquema + sp + mascaraSecreto(v)
	);

/*
 * Devuelve una copia en la que todo campo con nombre de secreto va enmascarado (texto) u
 * oculto (lo demás, salvo sí/no y nulos), a cualquier profundidad, y los textos sin
 * «Bearer …» en claro. No cambia el original.
 */
export function enmascararSecretos(x: unknown, profundidad = 0): unknown {
	if (profundidad > 20) return SECRETO_OCULTO;
	if (typeof x === 'string') {
		/*
		 * Un texto que es un JSON (`crudo`: la línea nativa de la trampa) se lee y se tapa por
		 * campos como el resto: por nombre de clave no se llegaba dentro de un texto.
		 */
		if (/^\s*[{[]/.test(x))
			try {
				const dentro: unknown = JSON.parse(x);
				if (dentro && typeof dentro === 'object')
					return JSON.stringify(enmascararSecretos(dentro, profundidad + 1));
			} catch {
				/* no es JSON: solo el «Bearer …» */
			}
		return taparTexto(x);
	}
	if (Array.isArray(x)) return x.map((v) => enmascararSecretos(v, profundidad + 1));
	if (x && typeof x === 'object') {
		const salida: Record<string, unknown> = {};
		for (const [k, v] of Object.entries(x as Record<string, unknown>)) {
			if (esNombreSecreto(k) && v !== null && v !== undefined && typeof v !== 'boolean')
				salida[k] =
					typeof v === 'string'
						? mascaraSecreto(v)
						: Array.isArray(v) && !v.length
							? v
							: SECRETO_OCULTO;
			else salida[k] = enmascararSecretos(v, profundidad + 1);
		}
		return salida;
	}
	return x;
}

/* Recorta cada texto a `max` caracteres (con «…»). */
function recortarTextos(x: unknown, max: number): unknown {
	if (typeof x === 'string') return x.length > max ? `${x.slice(0, max)}…` : x;
	if (Array.isArray(x)) return x.slice(0, 200).map((v) => recortarTextos(v, max));
	if (x && typeof x === 'object')
		return Object.fromEntries(
			Object.entries(x as Record<string, unknown>).map(([k, v]) => [k, recortarTextos(v, max)])
		);
	return x;
}

export const bytesJson = (x: unknown) => Buffer.byteLength(JSON.stringify(x), 'utf8');

/*
 * La línea de un evento tal como sale del nodo: el objeto JSON, enmascarado y dentro de
 * MAXIMO_LINEA_DETALLE. Cortar el texto por los bytes dejaría un JSON roto: se recortan
 * los textos, cada vez más, hasta que cabe; si ni así, solo un aviso. null si no es un
 * objeto JSON.
 */
export function lineaCompartible(
	linea: string | Record<string, unknown>,
	max = MAXIMO_LINEA_DETALLE
): Record<string, unknown> | null {
	let x: unknown = linea;
	if (typeof linea === 'string')
		try {
			x = JSON.parse(linea);
		} catch {
			return null;
		}
	if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
	const tapada = enmascararSecretos(x) as Record<string, unknown>;
	if (bytesJson(tapada) <= max) return tapada;
	for (const tope of [2048, 1024, 512, 256, 128, 64]) {
		const r = recortarTextos(tapada, tope) as Record<string, unknown>;
		if (bytesJson(r) <= max) return { ...r, recortada: true };
	}
	return { recortada: true };
}

/*
 * Los eventos en lotes que el panel acepta enteros (DETALLE_POR_LOTE y
 * BYTES_POR_LOTE_DETALLE, con el sobre). Uno que solo ya no cabe (no debería: su línea va
 * acotada) se queda fuera y se cuenta.
 */
export function lotesDeDetalle<T>(
	eventos: T[],
	maxBytes = BYTES_POR_LOTE_DETALLE,
	maxN = DETALLE_POR_LOTE
): { lotes: T[][]; descartados: number } {
	const lotes: T[][] = [];
	const SOBRE = bytesJson({ eventos: [] });
	let actual: T[] = [];
	let tamano = SOBRE;
	let descartados = 0;
	for (const e of eventos) {
		const b = bytesJson(e) + 1;
		if (SOBRE + b > maxBytes) {
			descartados++;
			continue;
		}
		if (actual.length && (tamano + b > maxBytes || actual.length >= maxN)) {
			lotes.push(actual);
			actual = [];
			tamano = SOBRE;
		}
		actual.push(e);
		tamano += b;
	}
	if (actual.length) lotes.push(actual);
	return { lotes, descartados };
}

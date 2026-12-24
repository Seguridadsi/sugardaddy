// SPDX-License-Identifier: AGPL-3.0-only
import { error } from '@sveltejs/kit';

/*
 * El cuerpo JSON de una entrada (sensores, actualizador, llave de emergencia,
 * passkeys), acotado ANTES de parsearlo: el servidor deja pasar hasta
 * BODY_SIZE_LIMIT (16 MiB) y `request.json()` lo leía y lo parseaba entero, con
 * cualquier profundidad y cualquier número de claves, para que lo recorriera
 * después código recursivo. Aquí:
 *   - bytes: se lee a trozos y se corta al pasar el tope (413); un cuerpo
 *     «chunked» no trae Content-Length, así que no basta con mirar la cabecera;
 *   - profundidad y número de claves: se miden con una pasada lineal sobre el
 *     texto, sin construir nada, y si pasan, 400 sin llamar a JSON.parse;
 *   - un JSON mal formado vale `null` (como el viejo `.json().catch(() => null)`):
 *     cada ruta contesta su propio 400.
 */
export type LimitesJson = {
	/* Bytes del cuerpo. */
	bytes?: number;
	/* Niveles de {} y [] anidados. */
	profundidad?: number;
	/* Claves de objeto en todo el documento. */
	claves?: number;
};

/* Lo normal de un sensor o del actualizador (un estado con cientos de trampas cabe de sobra). */
export const LIMITES_ENTRADA: Required<LimitesJson> = {
	bytes: 4 * 1024 * 1024,
	profundidad: 20,
	claves: 100_000
};

/* Lo de una persona (llave de emergencia, passkey, clonar una trampa): pocos KB. */
export const LIMITES_PEQUENOS: Required<LimitesJson> = {
	bytes: 64 * 1024,
	profundidad: 12,
	claves: 2_000
};

/* Por qué un texto pasa de los topes de forma, o null si cabe. Una pasada, sin asignar. */
export function excedeForma(
	texto: string,
	{ profundidad, claves }: Required<Pick<LimitesJson, 'profundidad' | 'claves'>>
): 'profundidad' | 'claves' | null {
	let nivel = 0;
	let n = 0;
	for (let i = 0; i < texto.length; i++) {
		const c = texto.charCodeAt(i);
		if (c === 0x22) {
			/* Una cadena: hasta su comilla de cierre, saltando lo escapado. */
			let j = i + 1;
			while (j < texto.length) {
				const d = texto.charCodeAt(j);
				if (d === 0x5c) j += 2;
				else if (d === 0x22) break;
				else j++;
			}
			/* Si la sigue un «:», era una clave. */
			let k = j + 1;
			while (k < texto.length && texto.charCodeAt(k) <= 0x20) k++;
			if (texto.charCodeAt(k) === 0x3a && ++n > claves) return 'claves';
			i = j;
		} else if (c === 0x7b || c === 0x5b) {
			if (++nivel > profundidad) return 'profundidad';
		} else if (c === 0x7d || c === 0x5d) nivel--;
	}
	return null;
}

export async function bytesAcotados(request: Request, tope: number): Promise<Uint8Array> {
	const largo = Number(request.headers.get('content-length') ?? 0);
	if (largo > tope) error(413, 'Request body too large');
	if (!request.body) return new Uint8Array();
	const lector = request.body.getReader();
	const trozos: Uint8Array[] = [];
	let n = 0;
	for (;;) {
		const { done, value } = await lector.read();
		if (done) break;
		n += value.byteLength;
		if (n > tope) {
			await lector.cancel().catch(() => {});
			error(413, 'Request body too large');
		}
		trozos.push(value);
	}
	const todo = new Uint8Array(n);
	let i = 0;
	for (const t of trozos) {
		todo.set(t, i);
		i += t.byteLength;
	}
	return todo;
}

/* `any` como `request.json()`: cada ruta valida lo suyo (y trata el null de un JSON roto). */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function leerJson(
	request: Request,
	limites: LimitesJson = LIMITES_ENTRADA
): Promise<any> {
	const l = { ...LIMITES_ENTRADA, ...limites };
	const texto = new TextDecoder().decode(await bytesAcotados(request, l.bytes));
	const forma = excedeForma(texto, l);
	if (forma === 'profundidad') error(400, 'JSON nested too deeply');
	if (forma === 'claves') error(400, 'JSON has too many keys');
	try {
		return JSON.parse(texto);
	} catch {
		return null;
	}
}

/*
 * Un JSON que llega dentro de un campo de formulario (el constructor de
 * plantillas manda «piezas» así): mismos topes de bytes y de forma que una
 * entrada pequeña, y null si no caben o no es JSON.
 */
export function parsearJsonAcotado(
	texto: string,
	limites: LimitesJson = LIMITES_PEQUENOS
): unknown {
	const l = { ...LIMITES_PEQUENOS, ...limites };
	if (texto.length > l.bytes || excedeForma(texto, l)) return null;
	try {
		return JSON.parse(texto);
	} catch {
		return null;
	}
}

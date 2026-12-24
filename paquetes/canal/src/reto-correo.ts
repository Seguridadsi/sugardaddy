// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La prueba de trabajo de los caminos abiertos que mandan correo (hallazgos C50 y
 * V17 de la auditoría de código del 2026-11-27): el registro de Community, la baja
 * de novedades y el código de recuperación los pide cualquiera sin credenciales, y
 * con unas pocas peticiones por hora se agotaba el cupo de correo del panel.
 *
 * El panel da un reto firmado y con caducidad (apps/central, reto-correo.ts); quien
 * pide busca un nonce tal que SHA-256(`${reto}.${nonce}`) empiece por `bits` bits a
 * cero, y el panel lo comprueba una sola vez antes de mandar el correo. Sin servicios
 * de fuera: lo mismo en el navegador (la web del panel) que en la consola.
 *
 * Este fichero no usa node:crypto: SHA-256 en JS puro, para que corra igual en el
 * navegador y en Node, y deprisa (el prefijo, que es el reto, se procesa una vez).
 * Se importa como `@sugardaddy/canal/reto-correo`.
 */

/* Los propósitos: cada uno es una vía abierta de correo del panel (cupo-abierto.ts). */
export const PROPOSITOS_RETO = ['alta', 'baja', 'recuperacion'] as const;
export type PropositoReto = (typeof PROPOSITOS_RETO)[number];

export const PREFIJO_RETO = 'r1';
export const TAM_MAX_RETO = 400;
/* El nonce va en decimal, como mucho 12 cifras: con 32 bits a cero sobran. */
export const NONCE = /^\d{1,12}$/;

export type DatosReto = {
	/* Propósito. */
	p: PropositoReto;
	/* Identificador aleatorio: lo que se apunta para que no se use dos veces. */
	i: string;
	/* Caducidad, en milisegundos desde 1970. */
	c: number;
	/* Bits a cero que se piden. */
	b: number;
};

/* Lo que dice el reto (sin comprobar la firma: eso solo lo puede hacer el panel). */
export function leerReto(reto: unknown): DatosReto | null {
	if (typeof reto !== 'string' || reto.length > TAM_MAX_RETO) return null;
	const partes = reto.split('.');
	if (partes.length !== 3 || partes[0] !== PREFIJO_RETO) return null;
	try {
		const d = JSON.parse(deBase64url(partes[1])) as DatosReto;
		if (
			!d ||
			!PROPOSITOS_RETO.includes(d.p) ||
			typeof d.i !== 'string' ||
			!/^[A-Za-z0-9_-]{16,64}$/.test(d.i) ||
			!Number.isSafeInteger(d.c) ||
			!Number.isInteger(d.b) ||
			d.b < 0 ||
			d.b > 32
		)
			return null;
		return d;
	} catch {
		return null;
	}
}

function deBase64url(t: string): string {
	const b = t.replace(/-/g, '+').replace(/_/g, '/');
	const bin = atob(b + '='.repeat((4 - (b.length % 4)) % 4));
	return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

/* ---------- SHA-256 ---------- */

const K = new Uint32Array([
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);
const INICIO = [
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];

const W = new Uint32Array(64);

/* Procesa un bloque de 64 bytes de `m` desde `o` sobre el estado `h`. */
function bloque(h: Uint32Array, m: Uint8Array, o: number) {
	for (let t = 0; t < 16; t++) {
		const j = o + t * 4;
		W[t] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3];
	}
	for (let t = 16; t < 64; t++) {
		const a = W[t - 15];
		const b = W[t - 2];
		const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
		const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
		W[t] = (W[t - 16] + s0 + W[t - 7] + s1) | 0;
	}
	let a = h[0],
		b = h[1],
		c = h[2],
		d = h[3],
		e = h[4],
		f = h[5],
		g = h[6],
		k = h[7];
	for (let t = 0; t < 64; t++) {
		const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
		const t1 = (k + S1 + ((e & f) ^ (~e & g)) + K[t] + W[t]) | 0;
		const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
		const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
		k = g;
		g = f;
		f = e;
		e = (d + t1) | 0;
		d = c;
		c = b;
		b = a;
		a = (t1 + t2) | 0;
	}
	h[0] = (h[0] + a) | 0;
	h[1] = (h[1] + b) | 0;
	h[2] = (h[2] + c) | 0;
	h[3] = (h[3] + d) | 0;
	h[4] = (h[4] + e) | 0;
	h[5] = (h[5] + f) | 0;
	h[6] = (h[6] + g) | 0;
	h[7] = (h[7] + k) | 0;
}

/*
 * Un preparado: el estado tras los bloques enteros del prefijo y lo que sobra, para
 * hashear `prefijo + sufijo` sin repetir el prefijo para cada nonce.
 */
type Preparado = { estado: Uint32Array; resto: Uint8Array; largo: number };

function preparar(prefijo: Uint8Array): Preparado {
	const estado = Uint32Array.from(INICIO);
	const enteros = prefijo.length - (prefijo.length % 64);
	for (let o = 0; o < enteros; o += 64) bloque(estado, prefijo, o);
	return { estado, resto: prefijo.slice(enteros), largo: prefijo.length };
}

const COLA = new Uint8Array(192);
const H = new Uint32Array(8);

/* Las 8 palabras del SHA-256 de prefijo + sufijo, en H. */
function terminar(p: Preparado, sufijo: Uint8Array, n: number) {
	H.set(p.estado);
	const largo = p.resto.length + n;
	const total = largo + 9 <= 64 ? 64 : largo + 9 <= 128 ? 128 : 192;
	COLA.fill(0, 0, total);
	COLA.set(p.resto, 0);
	COLA.set(sufijo.subarray(0, n), p.resto.length);
	COLA[largo] = 0x80;
	const bitsTotales = (p.largo + n) * 8;
	COLA[total - 4] = (bitsTotales >>> 24) & 0xff;
	COLA[total - 3] = (bitsTotales >>> 16) & 0xff;
	COLA[total - 2] = (bitsTotales >>> 8) & 0xff;
	COLA[total - 1] = bitsTotales & 0xff;
	/* Más de 512 MB de mensaje no hay: los bytes altos de la longitud se quedan a cero. */
	for (let o = 0; o < total; o += 64) bloque(H, COLA, o);
}

/* SHA-256 de un mensaje entero, en bytes. Para las pruebas y para comprobar. */
export function sha256(mensaje: Uint8Array): Uint8Array {
	const p = preparar(mensaje.subarray(0, mensaje.length - (mensaje.length % 64)));
	const cola = mensaje.subarray(mensaje.length - (mensaje.length % 64));
	terminar(p, cola, cola.length);
	const r = new Uint8Array(32);
	for (let i = 0; i < 8; i++) {
		r[i * 4] = H[i] >>> 24;
		r[i * 4 + 1] = (H[i] >>> 16) & 0xff;
		r[i * 4 + 2] = (H[i] >>> 8) & 0xff;
		r[i * 4 + 3] = H[i] & 0xff;
	}
	return r;
}

/* ¿Empiezan las palabras de H por `bits` bits a cero? */
function cerosEnH(bits: number): boolean {
	let quedan = bits;
	for (let i = 0; quedan > 0; i++) {
		if (quedan >= 32) {
			if (H[i] !== 0) return false;
			quedan -= 32;
		} else return H[i] >>> (32 - quedan) === 0;
	}
	return true;
}

const cifras = (nonce: number, en: Uint8Array) => {
	const t = String(nonce);
	for (let i = 0; i < t.length; i++) en[i] = t.charCodeAt(i);
	return t.length;
};

/* ¿Vale `nonce` para `reto` con `bits` bits a cero? */
export function cumpleReto(reto: string, nonce: string, bits: number): boolean {
	if (!NONCE.test(nonce)) return false;
	const p = preparar(new TextEncoder().encode(`${reto}.`));
	terminar(p, new TextEncoder().encode(nonce), nonce.length);
	return cerosEnH(bits);
}

/*
 * Busca el nonce desde `desde`, como mucho `cuantos` intentos. null si no lo encuentra
 * en ese tramo (quien llama sigue desde desde + cuantos).
 */
export function buscarNonce(
	reto: string,
	bits: number,
	desde = 0,
	cuantos = Number.MAX_SAFE_INTEGER
): string | null {
	const p = preparar(new TextEncoder().encode(`${reto}.`));
	const sufijo = new Uint8Array(16);
	const hasta = Math.min(desde + cuantos, 1e12);
	for (let n = desde; n < hasta; n++) {
		terminar(p, sufijo, cifras(n, sufijo));
		if (cerosEnH(bits)) return String(n);
	}
	return null;
}

/*
 * Lo mismo, a tramos, cediendo el paso entre uno y otro: ni la página ni el servidor
 * de la consola se quedan parados mientras tanto.
 */
export async function resolverReto(reto: string, bits: number, tramo = 50_000): Promise<string> {
	for (let desde = 0; desde < 1e12; desde += tramo) {
		const n = buscarNonce(reto, bits, desde, tramo);
		if (n !== null) return n;
		await new Promise((r) => setTimeout(r, 0));
	}
	throw new Error('No nonce found');
}

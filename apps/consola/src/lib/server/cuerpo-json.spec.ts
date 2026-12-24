// SPDX-License-Identifier: AGPL-3.0-only
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { LIMITES_PEQUENOS, excedeForma, leerJson } from './cuerpo-json';

const peticion = (cuerpo: BodyInit | null, cabeceras: Record<string, string> = {}) =>
	new Request('http://x/', {
		method: 'POST',
		body: cuerpo,
		headers: cabeceras,
		duplex: 'half'
	} as RequestInit);

const trozos = (partes: string[]) =>
	new ReadableStream<Uint8Array>({
		start(c) {
			for (const p of partes) c.enqueue(new TextEncoder().encode(p));
			c.close();
		}
	});

const estado = async (p: Promise<unknown>) =>
	p.then(
		(v) => ({ ok: v }),
		(e: { status?: number }) => ({ status: e.status })
	);

describe('excedeForma', () => {
	it('cuenta niveles y claves, no lo que hay dentro de las cadenas', () => {
		const l = { profundidad: 3, claves: 3 };
		expect(excedeForma('{"a":[1,{"b":2}]}', l)).toBeNull();
		expect(excedeForma('{"a":[1,{"b":[2]}]}', l)).toBe('profundidad');
		expect(excedeForma('{"a":1,"b":2,"c":3}', l)).toBeNull();
		expect(excedeForma('{"a":1,"b":2,"c":3,"d":4}', l)).toBe('claves');
		/* Corchetes, llaves, dos puntos y comillas escapadas dentro de una cadena no cuentan. */
		expect(excedeForma('{"a":"[[[[{{{{ \\" : \\"x\\": "}', l)).toBeNull();
		/* Una cadena valor que va seguida de coma no es una clave; con espacios antes de «:» sí. */
		expect(excedeForma('["a","b","c","d","e"]', l)).toBeNull();
		expect(excedeForma('{"a" :1,\n"b"\t:2,"c":3,"d":4}', l)).toBe('claves');
	});

	it('un documento enorme y profundo se mide sin recursión', () => {
		const hondo = '['.repeat(500_000) + ']'.repeat(500_000);
		expect(excedeForma(hondo, { profundidad: 20, claves: 10 })).toBe('profundidad');
	});
});

describe('leerJson', () => {
	it('lee un JSON normal y devuelve null si está roto o vacío', async () => {
		expect(await leerJson(peticion('{"a":[1,2]}'))).toEqual({ a: [1, 2] });
		expect(await leerJson(peticion('{roto'))).toBeNull();
		expect(await leerJson(peticion(''))).toBeNull();
		expect(await leerJson(peticion(null))).toBeNull();
	});

	it('413 por Content-Length antes de leer', async () => {
		const r = peticion('{}', { 'content-length': String(10 * 1024 * 1024) });
		expect(await estado(leerJson(r))).toEqual({ status: 413 });
	});

	it('413 en un cuerpo «chunked» que pasa del tope (sin Content-Length)', async () => {
		const grande = '"' + 'x'.repeat(1000) + '"';
		const r = peticion(trozos(['[', ...Array(100).fill(grande + ','), '1]']));
		expect(r.headers.get('content-length')).toBeNull();
		expect(await estado(leerJson(r, { bytes: 10_000 }))).toEqual({ status: 413 });
	});

	it('400 por profundidad y por claves, sin parsear', async () => {
		expect(await estado(leerJson(peticion('['.repeat(30) + ']'.repeat(30))))).toEqual({
			status: 400
		});
		const muchas = '{' + Array.from({ length: 2_500 }, (_, i) => `"k${i}":1`).join(',') + '}';
		expect(await estado(leerJson(peticion(muchas), LIMITES_PEQUENOS))).toEqual({ status: 400 });
		expect(await leerJson(peticion(muchas))).toBeTruthy();
	});

	it('los topes de ruta pisan los de entrada', async () => {
		expect(
			await estado(leerJson(peticion('{"a":"' + 'x'.repeat(2000) + '"}'), { bytes: 1000 }))
		).toEqual({
			status: 413
		});
	});
});

describe('parsearJsonAcotado', () => {
	it('null si pasa de los topes o no es JSON', async () => {
		const { parsearJsonAcotado } = await import('./cuerpo-json');
		expect(parsearJsonAcotado('[{"a":1}]')).toEqual([{ a: 1 }]);
		expect(parsearJsonAcotado('[{roto')).toBeNull();
		expect(parsearJsonAcotado('['.repeat(50) + ']'.repeat(50))).toBeNull();
		expect(parsearJsonAcotado('"' + 'x'.repeat(70_000) + '"')).toBeNull();
	});
});

/* Ninguna ruta lee el JSON de una petición sin los topes: todas pasan por leerJson. */
describe('las rutas usan leerJson', () => {
	const raiz = new URL('../../routes', import.meta.url).pathname;
	const rutas = (d: string): string[] =>
		readdirSync(d, { withFileTypes: true }).flatMap((e) =>
			e.isDirectory()
				? rutas(join(d, e.name))
				: e.name.startsWith('+server') || e.name.startsWith('+page.server')
					? [join(d, e.name)]
					: []
		);
	it('ni request.json() ni event.request.json()', () => {
		const sueltas = rutas(raiz).filter((f) => /request\.json\(\)/.test(readFileSync(f, 'utf8')));
		expect(sueltas.map((f) => f.slice(raiz.length))).toEqual([]);
	});
});

describe('una ruta real: la entrada con la llave de emergencia', () => {
	it('413 con un cuerpo grande y 400 con uno profundo o que no es un objeto, sin tocar nada', async () => {
		vi.doMock('#lib/server/auth/sesion.ts', () => ({ abrir: vi.fn() }));
		vi.doMock('#lib/server/consultas.ts', () => ({ auditar: vi.fn() }));
		const verificarEntrada = vi.fn();
		vi.doMock('#lib/server/emergencia.ts', () => ({ verificarEntrada }));
		const { POST } = await import('../../routes/emergency/verify/+server');
		const llamar = (cuerpo: string) =>
			estado(
				Promise.resolve(
					(POST as (e: unknown) => Promise<unknown>)({
						url: new URL('http://x/'),
						cookies: { get: () => undefined, delete: () => {} },
						request: peticion(cuerpo)
					})
				)
			);
		expect(await llamar('{"id":"' + 'x'.repeat(100_000) + '"}')).toEqual({ status: 413 });
		expect(await llamar('['.repeat(40) + ']'.repeat(40))).toEqual({ status: 400 });
		expect(await llamar('[1,2]')).toEqual({ status: 400 });
		expect(await llamar('no es json')).toEqual({ status: 400 });
		expect(verificarEntrada).not.toHaveBeenCalled();
	});
});

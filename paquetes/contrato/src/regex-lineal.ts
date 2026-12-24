// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los «pattern» de los parámetros, en tiempo lineal (auditoría 2026-11-27, C13).
 *
 * Los manifiestos de partner los escribe un tercero y llegan firmados por él: con el motor de
 * retroceso de JavaScript, un pattern como ^(a+)+$ o ^a*a*a*a*b$ deja la consola sin CPU en
 * cada validación (cada 10 s por sensor). Aquí se compilan a un autómata (Thompson) y se
 * recorren con todos los estados a la vez: el coste es la longitud del valor por el tamaño
 * del autómata, sin retroceso, sea cual sea el pattern.
 *
 * Admite lo que usan los manifiestos: literales y escapes, clases ([…], \d \w \s y sus
 * negadas, .), grupos ((…), (?:…), (?<n>…)), alternativas, ^ y $, cuantificadores (* + ?
 * {n} {n,} {n,m}, también perezosos), propiedades Unicode (\p{L}, de un carácter cada vez)
 * y la anticipación de longitud (?=.{a,b}$). Lo que no se puede hacer sin retroceso
 * (referencias atrás, otras anticipaciones, \b) no compila: el manifiesto se rechaza, como
 * con RE2. Con la bandera «u», como Ajv.
 *
 * Es código puro: corre igual en la consola, en la central y en el navegador.
 */

type Rango = [number, number];
/* «props»: las propiedades Unicode (\p{L}…), cada una un RegExp de un solo carácter. */
type Conjunto = { rangos: Rango[]; negado: boolean; props?: RegExp[] };
type Nodo =
	| { t: 'alt'; ramas: Nodo[][] }
	| { t: 'car'; c: Conjunto }
	| { t: 'grupo'; alt: Nodo }
	| { t: 'inicio' }
	| { t: 'fin' }
	| { t: 'largo'; min: number; max: number }
	| { t: 'rep'; n: Nodo; min: number; max: number };

const FIN_LINEA: Rango[] = [
	[0x0a, 0x0a],
	[0x0d, 0x0d],
	[0x2028, 0x2029]
];
const DIGITO: Rango[] = [[0x30, 0x39]];
const PALABRA: Rango[] = [
	[0x30, 0x39],
	[0x41, 0x5a],
	[0x5f, 0x5f],
	[0x61, 0x7a]
];
const ESPACIO: Rango[] = [
	[0x09, 0x0d],
	[0x20, 0x20],
	[0xa0, 0xa0],
	[0x1680, 0x1680],
	[0x2000, 0x200a],
	[0x2028, 0x2029],
	[0x202f, 0x202f],
	[0x205f, 0x205f],
	[0x3000, 0x3000],
	[0xfeff, 0xfeff]
];

/* Tope del autómata: con él, el coste por carácter queda acotado. */
const MAX_ESTADOS = 50_000;
const MAX_PATTERN = 4096;

class NoAdmitido extends Error {}

function parsear(p: string): Nodo {
	const cps = [...p].map((c) => c.codePointAt(0)!);
	let i = 0;
	const ve = (c: string) => cps[i] === c.codePointAt(0);
	const no = (que: string): never => {
		throw new NoAdmitido(`the pattern uses ${que}, which cannot be checked in linear time`);
	};
	const numero = () => {
		let n = '';
		while (i < cps.length && cps[i] >= 0x30 && cps[i] <= 0x39) n += String.fromCodePoint(cps[i++]);
		return n === '' ? null : Number(n);
	};
	const hex = (n: number) => {
		const s = String.fromCodePoint(...cps.slice(i, i + n));
		if (!new RegExp(`^[0-9A-Fa-f]{${n}}$`).test(s)) throw new SyntaxError('bad escape');
		i += n;
		return parseInt(s, 16);
	};
	/* Un escape tras «\»: un conjunto o un carácter. */
	const escape = (enClase: boolean): Conjunto | number => {
		const c = String.fromCodePoint(cps[i++]);
		switch (c) {
			case 'd':
				return { rangos: DIGITO, negado: false };
			case 'D':
				return { rangos: DIGITO, negado: true };
			case 'w':
				return { rangos: PALABRA, negado: false };
			case 'W':
				return { rangos: PALABRA, negado: true };
			case 's':
				return { rangos: ESPACIO, negado: false };
			case 'S':
				return { rangos: ESPACIO, negado: true };
			case 't':
				return 0x09;
			case 'n':
				return 0x0a;
			case 'r':
				return 0x0d;
			case 'f':
				return 0x0c;
			case 'v':
				return 0x0b;
			case '0':
				return 0;
			case 'x':
				return hex(2);
			case 'u':
				if (ve('{')) {
					i++;
					const ini = i;
					while (i < cps.length && !ve('}')) i++;
					const v = parseInt(String.fromCodePoint(...cps.slice(ini, i)), 16);
					i++;
					return v;
				}
				return hex(4);
			case 'c': {
				const l = cps[i++];
				return l % 32;
			}
			case 'b':
				return enClase ? 0x08 : no('\\b');
			case 'B':
				return no('\\B');
			case 'k':
				return no('a named back reference');
			case 'p':
			case 'P': {
				/* Una propiedad Unicode: la comprueba RegExp, pero carácter a carácter. */
				const ini = i;
				while (i < cps.length && !ve('}')) i++;
				i++;
				const re = new RegExp(`^\\${c}${String.fromCodePoint(...cps.slice(ini, i))}$`, 'u');
				return { rangos: [], negado: false, props: [re] };
			}
			default:
				if (/[1-9]/.test(c)) return no('a back reference');
				return c.codePointAt(0)!;
		}
	};
	const clase = (): Conjunto => {
		const negado = ve('^');
		if (negado) i++;
		const rangos: Rango[] = [];
		const props: RegExp[] = [];
		const atomo = (): Conjunto | number => {
			if (ve('\\')) {
				i++;
				return escape(true);
			}
			return cps[i++];
		};
		while (i < cps.length && !ve(']')) {
			const a = atomo();
			if (typeof a !== 'number') {
				if (a.props) {
					props.push(...a.props);
					continue;
				}
				if (a.negado) {
					/* [\W], [\S], [\D]: el complemento, como rangos. */
					let desde = 0;
					for (const [lo, hi] of a.rangos) {
						if (lo > desde) rangos.push([desde, lo - 1]);
						desde = hi + 1;
					}
					rangos.push([desde, 0x10ffff]);
				} else rangos.push(...a.rangos);
				continue;
			}
			if (ve('-') && cps[i + 1] !== undefined && cps[i + 1] !== ']'.codePointAt(0)) {
				i++;
				const b = atomo();
				if (typeof b !== 'number') throw new SyntaxError('bad range');
				rangos.push([a, b]);
			} else rangos.push([a, a]);
		}
		i++;
		return props.length ? { rangos, negado, props } : { rangos, negado };
	};
	const alternativa = (): Nodo => {
		const ramas: Nodo[][] = [[]];
		while (i < cps.length && !ve(')')) {
			if (ve('|')) {
				i++;
				ramas.push([]);
				continue;
			}
			ramas[ramas.length - 1].push(elemento());
		}
		return { t: 'alt', ramas };
	};
	const atomo = (): Nodo => {
		const c = String.fromCodePoint(cps[i++]);
		if (c === '^') return { t: 'inicio' };
		if (c === '$') return { t: 'fin' };
		if (c === '.') return { t: 'car', c: { rangos: FIN_LINEA, negado: true } };
		if (c === '[') return { t: 'car', c: clase() };
		if (c === '\\') {
			const e = escape(false);
			return { t: 'car', c: typeof e === 'number' ? { rangos: [[e, e]], negado: false } : e };
		}
		if (c === '(') {
			if (ve('?')) {
				i++;
				if (ve(':')) i++;
				else if (
					ve('<') &&
					cps[i + 1] !== '='.codePointAt(0) &&
					cps[i + 1] !== '!'.codePointAt(0)
				) {
					while (i < cps.length && !ve('>')) i++;
					i++;
				} else if (ve('=')) {
					/* Solo (?=.{a,b}$) o (?=.{a,}$): una cota de lo que queda por leer. */
					const m = /^=\.\{(\d+)(,(\d*))?\}\$\)/.exec(String.fromCodePoint(...cps.slice(i)));
					if (!m) return no('a lookahead other than (?=.{a,b}$)');
					i += m[0].length;
					const min = Number(m[1]);
					return {
						t: 'largo',
						min,
						max: m[2] === undefined ? min : m[3] ? Number(m[3]) : Infinity
					};
				} else return no('a lookaround');
			}
			const alt = alternativa();
			i++;
			return { t: 'grupo', alt };
		}
		return { t: 'car', c: { rangos: [[c.codePointAt(0)!, c.codePointAt(0)!]], negado: false } };
	};
	const elemento = (): Nodo => {
		let n = atomo();
		for (;;) {
			let min: number;
			let max: number;
			if (ve('*')) [min, max, i] = [0, Infinity, i + 1];
			else if (ve('+')) [min, max, i] = [1, Infinity, i + 1];
			else if (ve('?')) [min, max, i] = [0, 1, i + 1];
			else if (ve('{')) {
				const antes = i;
				i++;
				const a = numero();
				if (a === null) {
					i = antes;
					break;
				}
				min = a;
				max = a;
				if (ve(',')) {
					i++;
					const b = numero();
					max = b === null ? Infinity : b;
				}
				if (!ve('}')) {
					i = antes;
					break;
				}
				i++;
			} else break;
			if (ve('?')) i++;
			n = { t: 'rep', n, min, max };
		}
		return n;
	};
	const raiz = alternativa();
	if (i < cps.length) throw new SyntaxError('unbalanced )');
	return raiz;
}

/* El autómata: cada estado, con lo que pide y adónde sigue. */
type Estado =
	| { t: 'car'; c: Conjunto; sig: number }
	| { t: 'div'; a: number; b: number }
	| { t: 'vacio'; sig: number }
	| { t: 'inicio' | 'fin'; sig: number }
	| { t: 'largo'; min: number; max: number; sig: number }
	| { t: 'fin-ok' };

function compilar(raiz: Nodo): { estados: Estado[]; entrada: number } {
	const estados: Estado[] = [{ t: 'fin-ok' }];
	const nuevo = (e: Estado) => {
		if (estados.length >= MAX_ESTADOS)
			throw new NoAdmitido('the pattern is too large to check in linear time');
		estados.push(e);
		return estados.length - 1;
	};
	/* Compila n de forma que, al acabar, siga en «sig». Devuelve su entrada. */
	const c = (n: Nodo, sig: number): number => {
		switch (n.t) {
			case 'car':
				return nuevo({ t: 'car', c: n.c, sig });
			case 'inicio':
			case 'fin':
				return nuevo({ t: n.t, sig });
			case 'largo':
				return nuevo({ t: 'largo', min: n.min, max: n.max, sig });
			case 'grupo':
				return c(n.alt, sig);
			case 'alt': {
				const entradas = n.ramas.map((r) => r.reduceRight((s, x) => c(x, s), sig));
				return entradas.reduceRight((b, a) => nuevo({ t: 'div', a, b }));
			}
			case 'rep': {
				let e = sig;
				if (n.max === Infinity) {
					const bucle = nuevo({ t: 'div', a: -1, b: sig });
					const cuerpo = c(n.n, bucle);
					(estados[bucle] as { a: number }).a = cuerpo;
					e = bucle;
				} else for (let k = n.min; k < n.max; k++) e = nuevo({ t: 'div', a: c(n.n, e), b: sig });
				for (let k = 0; k < n.min; k++) e = c(n.n, e);
				return e === sig ? nuevo({ t: 'vacio', sig }) : e;
			}
		}
	};
	return { estados, entrada: c(raiz, 0) };
}

const enConjunto = (c: Conjunto, x: number) =>
	(c.rangos.some(([lo, hi]) => x >= lo && x <= hi) ||
		(c.props?.some((re) => re.test(String.fromCodePoint(x))) ?? false)) !== c.negado;

export type RegExpLineal = { test(s: string): boolean; toString(): string; source: string };

/* Lanza si el pattern no es válido en JavaScript (con «u») o no se puede recorrer sin retroceso. */
export function regexLineal(pattern: string, flags = 'u'): RegExpLineal {
	if (pattern.length > MAX_PATTERN) throw new NoAdmitido('the pattern is too long');
	if (flags.replace('u', '') !== '') throw new NoAdmitido(`unsupported flags: ${flags}`);
	/* Que sea válido para JavaScript: compilarlo no ejecuta nada. */
	new RegExp(pattern, 'u');
	const { estados, entrada } = compilar(parsear(pattern));
	return {
		source: pattern,
		toString: () => `/${pattern}/${flags}`,
		test(s: string) {
			const cps = [...s].map((x) => x.codePointAt(0)!);
			const n = cps.length;
			/* Desde cada posición, si queda un fin de línea por delante (para la anticipación). */
			const finLinea: boolean[] = new Array(n + 1).fill(false);
			for (let k = n - 1; k >= 0; k--)
				finLinea[k] = finLinea[k + 1] || enConjunto({ rangos: FIN_LINEA, negado: false }, cps[k]);
			const visto = new Int32Array(estados.length).fill(-1);
			let actuales: number[] = [];
			let hayFin = false;
			const anadir = (lista: number[], e: number, pos: number) => {
				const pila = [e];
				while (pila.length) {
					const x = pila.pop()!;
					if (visto[x] === pos) continue;
					visto[x] = pos;
					const st = estados[x];
					switch (st.t) {
						case 'fin-ok':
							hayFin = true;
							break;
						case 'car':
							lista.push(x);
							break;
						case 'div':
							pila.push(st.b, st.a);
							break;
						case 'vacio':
							pila.push(st.sig);
							break;
						case 'inicio':
							if (pos === 0) pila.push(st.sig);
							break;
						case 'fin':
							if (pos === n) pila.push(st.sig);
							break;
						case 'largo':
							if (n - pos >= st.min && n - pos <= st.max && !finLinea[pos]) pila.push(st.sig);
							break;
					}
				}
			};
			for (let pos = 0; ; pos++) {
				/* Búsqueda, como RegExp.test: en cada posición puede empezar una coincidencia. */
				anadir(actuales, entrada, pos);
				if (hayFin) return true;
				if (pos === n) return false;
				const siguientes: number[] = [];
				for (const x of actuales) {
					const st = estados[x] as { c: Conjunto; sig: number };
					if (enConjunto(st.c, cps[pos])) anadir(siguientes, st.sig, pos + 1);
				}
				if (hayFin) return true;
				actuales = siguientes;
			}
		}
	};
}

/* Para el `code.regExp` de Ajv: el mismo motor en cada `pattern` de los esquemas. */
export const regExpAjv = Object.assign(
	(pattern: string, flags: string) => regexLineal(pattern, flags),
	{
		code: 'regexLineal'
	}
);

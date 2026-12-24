// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El motor lineal de los pattern (C13): dice lo mismo que RegExp con cada pattern de los
 * manifiestos del repo, y los de retroceso exponencial o polinómico se resuelven al momento.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { regexLineal } from './regex-lineal.ts';
import { leerHoneycosa, validarParametros } from './validar.ts';

const RAIZ = new URL('../../../', import.meta.url).pathname;

/* Cada pattern de los manifiestos del repo, con los valores que aparecen junto a él. */
function patterns(): Map<string, Set<string>> {
	const fuera = new Map<string, Set<string>>();
	const valores: string[] = [];
	const recorrer = (o: unknown) => {
		if (!o || typeof o !== 'object') return;
		for (const [k, v] of Object.entries(o)) {
			if (k === 'pattern' && typeof v === 'string') fuera.set(v, fuera.get(v) ?? new Set());
			else if (typeof v === 'string' && v.length < 300) valores.push(v);
			else recorrer(v);
		}
	};
	const andar = (d: string) => {
		for (const f of readdirSync(d)) {
			const r = join(d, f);
			if (statSync(r).isDirectory()) andar(r);
			else if (/\.ya?ml$/.test(f)) {
				try {
					recorrer(parse(readFileSync(r, 'utf8')));
				} catch {
					/* no es YAML de manifiesto */
				}
			}
		}
	};
	andar(join(RAIZ, 'modulos'));
	for (const s of fuera.values()) for (const v of valores) s.add(v);
	return fuera;
}

/*
 * Valores de prueba: los del repo que el pattern acepta (y sus recortes y mutaciones), una
 * muestra de los que no, y cadenas al azar.
 */
function candidatos(p: string, base: Set<string>, semilla: number): string[] {
	let x = semilla;
	const azar = (n: number) => ((x = (x * 1103515245 + 12345) % 2 ** 31), x % n);
	const alfabeto = 'aZ09-_.:/\\ ,;\'"`$<>|*?()[]{}\n\r\t@=+%&#!~^ñé\u2028';
	const nativa = new RegExp(p, 'u');
	const todos = [...base];
	const buenos = todos.filter((v) => nativa.test(v)).slice(0, 60);
	const fuera = new Set<string>(['', 'a', '0', '-', ' ', '\n', 'a'.repeat(300)]);
	for (let k = 0; k < 60 && todos.length; k++) fuera.add(todos[azar(todos.length)]);
	for (const v of buenos) {
		fuera.add(v);
		fuera.add(v.slice(1));
		fuera.add(v.slice(0, -1));
		fuera.add(v + v);
		fuera.add(v + '\n');
		fuera.add(v.toUpperCase());
		for (let k = 0; k < 4; k++) {
			const i = azar(v.length + 1);
			fuera.add(v.slice(0, i) + alfabeto[azar(alfabeto.length)] + v.slice(i));
		}
	}
	for (let k = 0; k < 150; k++) {
		let s = '';
		const l = azar(40);
		for (let j = 0; j < l; j++) s += alfabeto[azar(alfabeto.length)];
		fuera.add(s);
	}
	return [...fuera];
}

/*
 * Los recuentos y el manifiesto de partida son del catálogo entero (Cloud). En el
 * árbol de Community solo hay unas pocas trampas y no está agente-hermes: allí se
 * prueba el motor con los casos fijos de abajo.
 */
const CATALOGO_ENTERO = existsSync(join(RAIZ, 'modulos/trampas/agente-hermes/trampa.yaml'));

describe('regexLineal', () => {
	it.skipIf(!CATALOGO_ENTERO)(
		'dice lo mismo que RegExp con cada pattern de los manifiestos',
		() => {
			const todos = patterns();
			expect(todos.size).toBeGreaterThan(100);
			let casos = 0;
			for (const [p, base] of todos) {
				const nativa = new RegExp(p, 'u');
				const lineal = regexLineal(p);
				for (const v of candidatos(p, base, p.length)) {
					casos++;
					if (lineal.test(v) !== nativa.test(v))
						throw new Error(
							`${p} con ${JSON.stringify(v)}: ${lineal.test(v)} y RegExp ${nativa.test(v)}`
						);
				}
			}
			expect(casos).toBeGreaterThan(10_000);
		},
		/* Recorre todo el catálogo: ~2 s en local, más de 6 s en un ejecutor cargado (la CI cayó a los 5 s por defecto). */
		60_000
	);

	it('casos sueltos: anclas, alternativas, perezosos, búsqueda sin anclar', () => {
		const iguales: [string, string[]][] = [
			['a|b', ['a', 'xb', 'c', '']],
			['^a|b$', ['a', 'ba', 'ab', 'xb', 'xa']],
			['(?:ab)+?c', ['abc', 'ababc', 'ac', 'xxababcx']],
			['^(?=.{2,3}$)a+$', ['a', 'aa', 'aaa', 'aaaa', 'a\na']],
			['^(?=.{2,}$)[a-z]+$', ['a', 'ab', 'abcdef']],
			['^(?<n>x)y$', ['xy', 'x']],
			['^[\\W\\d]+$', ['!!', '12', 'a', '_']],
			['^\\u{1F600}.$', ['\u{1F600}x', '\u{1F600}', '\u{1F600}\u{1F601}']],
			['^a{0}b$', ['b', 'ab']],
			['^(a*)*$', ['', 'aaa', 'b']],
			['^[^\\s]{2}\\S$', ['abc', 'a c']],
			['^\\x41\\u0042\\t\\$$', ['AB\t$']],
			['^[\\b]$', ['\b']],
			['^[\\p{L}\\p{N}_-]+\\P{L}$', ['añ_1!', 'ab', 'a1']]
		];
		for (const [p, vs] of iguales)
			for (const v of vs)
				expect(regexLineal(p).test(v), `${p} ${JSON.stringify(v)}`).toBe(
					new RegExp(p, 'u').test(v)
				);
	});

	it('los pattern de retroceso se resuelven al momento (C13)', () => {
		const base = 'a'.repeat(5000) + '!';
		for (const p of [
			'^(a+)+$',
			'^((a)+)+$',
			'^(?:(a+)+b|[a!]+)$',
			'^a*a*a*a*a*a*b$',
			'^(a|a)*$',
			'^(a|aa)+$'
		]) {
			const t = Date.now();
			expect(regexLineal(p).test(base), p).toBe(p === '^(?:(a+)+b|[a!]+)$');
			expect(Date.now() - t, p).toBeLessThan(1000);
		}
	});

	it('lo que no se puede sin retroceso no compila', () => {
		for (const p of ['^(a)\\1$', '^(?!a)b$', '^(?<=a)b$', '\\bword\\b', '^(?=a)a$', '^\\k<n>$'])
			expect(() => regexLineal(p), p).toThrow();
		expect(() => regexLineal('^(a$')).toThrow();
	});
});

describe.skipIf(!CATALOGO_ENTERO)('los parámetros de un manifiesto de partner (C13)', () => {
	/* Un manifiesto de verdad del repo con el pattern de su primer parámetro cambiado. */
	const manifiesto = (pattern: string) =>
		readFileSync(join(RAIZ, 'modulos/trampas/agente-hermes/trampa.yaml'), 'utf8').replace(
			/^(\s+pattern: ).*$/m,
			(_, a) => a + JSON.stringify(pattern)
		);

	it('el manifiesto de partida se lee', () => {
		expect(leerHoneycosa(manifiesto('^[a-z]{1,20}$')).ok).toBe(true);
	});

	it('un pattern de retroceso no bloquea la validación de los parámetros', () => {
		const esquema = {
			type: 'object',
			properties: { nombre: { type: 'string', pattern: '^(?:(a+)+b|[a!]+)$' } }
		} as const;
		const t = Date.now();
		const r = validarParametros(esquema as never, { nombre: 'a'.repeat(64) + '!' });
		expect(Date.now() - t).toBeLessThan(1000);
		expect(r.ok).toBe(true);
	});

	it('un pattern con referencia atrás hace que el manifiesto no se lea', () => {
		const r = leerHoneycosa(manifiesto('^(a)\\1$'));
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.errores.join('\n')).toMatch(/no compila|linear time/);
	});
});

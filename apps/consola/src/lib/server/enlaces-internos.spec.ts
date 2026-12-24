// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Enlaces e impresiones que tienen que caer en una ruta que existe de verdad (src/routes):
 *
 *  - lo que imprime el instalador del nodo (`$URL/…` en despliegue/nodo/*.sh): lo copia el
 *    cliente y lo pega en el navegador. Pasó con /emergencia, que dejó de existir al pasar la
 *    interfaz a inglés: solo funcionaba por la tabla de rutas de antes (rutas-antiguas.ts);
 *  - cada enlace de la interfaz y cada redirección escrita a mano (href, goto, resolve,
 *    redirect, action, fetch);
 *  - la tabla de rutas de antes: adonde manda cada una tiene que existir;
 *  - ninguna cadena del código usa un nombre de ruta en castellano ya retirado.
 *
 * Sin base de datos. Las rutas salen de los ficheros +page/+server, con [x] y [...x] como
 * comodín. Un enlace dinámico (href={variable}) no se puede comprobar aquí.
 *
 * Esta prueba viaja a la edición Community (herramientas/construir-community.sh), donde faltan
 * las rutas de pago (/sources, /incidents, /compliance/report…). Allí un enlace a una ruta que
 * no existe solo vale si el propio código lo pinta únicamente donde la pieza existe: dentro de
 * un `{#if …}` cuya condición nombra una de las marcas de edición (CONDICION_DE_EDICION), o en
 * un trozo de script con esa marca en las tres líneas anteriores. En el árbol de Cloud no se
 * perdona nada.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const RAIZ = join(import.meta.dirname, '../../../../..');
const APP = join(RAIZ, 'apps/consola');
const RUTAS = join(APP, 'src/routes');

function ficheros(dir: string, salida: string[] = []): string[] {
	for (const n of readdirSync(dir)) {
		const p = join(dir, n);
		if (statSync(p).isDirectory()) ficheros(p, salida);
		else salida.push(p);
	}
	return salida;
}

/* Las rutas reales, cada una como expresión regular sobre la ruta sin consulta ni ancla. */
const PATRONES: RegExp[] = (() => {
	const dirs = new Set<string>();
	for (const f of ficheros(RUTAS)) {
		if (!/^\+(page|server)[.\w]*$/.test(f.split('/').pop()!)) continue;
		const rel = relative(RUTAS, join(f, '..'));
		dirs.add(
			rel
				.split('/')
				.filter((s) => s && !/^\(.*\)$/.test(s))
				.join('/')
		);
	}
	return [...dirs].map((d) => {
		const tramos = d
			.split('/')
			.filter(Boolean)
			.map((s) =>
				/^\[\.\.\./.test(s)
					? '.+'
					: /^\[\[/.test(s)
						? '[^/]*'
						: /^\[/.test(s)
							? '[^/]+'
							: s.replace(/\./g, '\\.')
			);
		return new RegExp(`^/${tramos.join('/')}/?$`);
	});
})();

function existe(ruta: string): boolean {
	return PATRONES.some((p) => p.test(ruta)) || existsSync(join(APP, 'static', ruta));
}

/* Una referencia tal como está escrita -> la ruta que comprobamos (sin consulta ni ancla, `${…}` y `{…}` = un tramo). */
function limpia(r: string): string {
	return r
		.replace(/\$\{[^}]*\}/g, 'x')
		.replace(/\{[^}]*\}/g, 'x')
		.split(/[?#]/)[0];
}

/* El árbol de Cloud lleva el panel central; el de Community no. */
const ES_CLOUD = existsSync(join(RAIZ, 'apps/central'));

/*
 * Marcas con las que el código decide pintar algo de pago: `community` (la edición), `origenes`,
 * `aOrigenes` y `conocido` (solo hay datos con Orígenes conocidos) y `pentest` (solo hay ventanas
 * en Cloud).
 */
const CONDICION_DE_EDICION = /\b(community|origenes|aOrigenes|conocido|pentest)\b/;

/* ¿El enlace que empieza en `pos` solo se pinta donde la pieza existe? */
function condicionadoPorEdicion(fichero: string, texto: string, pos: number): boolean {
	const antes = texto.slice(0, pos);
	if (fichero.endsWith('.svelte')) {
		const pila: string[] = [];
		for (const m of antes.matchAll(/\{#if\s+([^}]*)\}|\{:else if\s+([^}]*)\}|\{\/if\}/g)) {
			if (m[1] !== undefined) pila.push(m[1]);
			else if (m[2] !== undefined) pila[pila.length - 1] = m[2];
			else pila.pop();
		}
		if (pila.some((c) => CONDICION_DE_EDICION.test(c))) return true;
	}
	const lineas = antes.split('\n');
	return CONDICION_DE_EDICION.test(lineas.slice(-4).join('\n'));
}

const codigo = ficheros(join(APP, 'src')).filter(
	(f) => /\.(svelte|ts)$/.test(f) && !/\.(spec|test)\.ts$/.test(f)
);

describe('lo que imprime el instalador cae en una ruta de la consola', () => {
	const sh = readdirSync(join(RAIZ, 'despliegue/nodo')).filter((f) => f.endsWith('.sh'));
	const impresas: { fichero: string; ruta: string }[] = [];
	for (const f of sh) {
		const t = readFileSync(join(RAIZ, 'despliegue/nodo', f), 'utf8');
		for (const m of t.matchAll(/\$\{?URL\}?(\/[A-Za-z0-9._\-/]*)/g))
			impresas.push({ fichero: f, ruta: m[1] });
	}

	it('imprime alguna ruta (si no, esta prueba no mira nada)', () => {
		expect(impresas.length).toBeGreaterThan(0);
	});

	it('cada ruta impresa existe tal cual, no por la tabla de rutas de antes', () => {
		const mal = impresas.filter(({ ruta }) => !existe(ruta));
		expect(mal, 'rutas que imprime el instalador y la consola no tiene').toEqual([]);
	});

	it('la ruta del código de emergencia es la de la consola', () => {
		const instalar = readFileSync(join(RAIZ, 'despliegue/nodo/instalar.sh'), 'utf8');
		expect(instalar).toMatch(/email does not arrive: \$URL\/emergency"/);
	});
});

describe('enlaces de la interfaz', () => {
	const LLAMADAS = [
		/\bhref=\{?\s*(?:resolve\(\s*)?["'`](\/[^"'`]*)["'`]/g,
		/\b(?:goto|resolve|fetch)\(\s*["'`](\/[^"'`]*)["'`]/g,
		/\bredirect\(\s*\d+\s*,\s*["'`](\/[^"'`]*)["'`]/g,
		/\baction=\{?\s*["'`](\/[^"'`?]*)["'`]/g
	];

	it('cada href, goto, resolve, redirect, action y fetch escrito a mano llega a una ruta que existe', () => {
		const mal: string[] = [];
		let vistos = 0;
		for (const f of codigo) {
			const t = readFileSync(f, 'utf8');
			for (const re of LLAMADAS) {
				for (const m of t.matchAll(re)) {
					if (m[1].startsWith('//')) continue;
					vistos++;
					/* `/sensors${url.search}`: lo que sigue a la ruta no es un tramo más. */
					const ruta = limpia(m[1].replace(/\$\{[^}]*search[^}]*\}$/, ''));
					if (existe(ruta)) continue;
					if (!ES_CLOUD && condicionadoPorEdicion(f, t, m.index)) continue;
					mal.push(`${relative(RAIZ, f)}: ${m[1]}`);
				}
			}
		}
		expect(vistos).toBeGreaterThan(100);
		expect([...new Set(mal)]).toEqual([]);
	});

	it('ninguna cadena del código usa un nombre de ruta en castellano ya retirado', () => {
		const tabla = readFileSync(join(APP, 'src/lib/rutas-antiguas.ts'), 'utf8');
		const viejas = new Set<string>();
		for (const m of tabla.matchAll(/\['\/([a-z-]+)[/'*]/g)) viejas.add(m[1]);
		const actuales = new Set(
			readdirSync(RUTAS, { withFileTypes: true })
				.filter((d) => d.isDirectory())
				.map((d) => d.name)
		);
		const retiradas = [...viejas].filter((v) => !actuales.has(v));
		expect(retiradas).toContain('emergencia');
		const mal: string[] = [];
		for (const f of codigo) {
			if (f.endsWith('rutas-antiguas.ts')) continue;
			const t = readFileSync(f, 'utf8');
			for (const m of t.matchAll(/["'`]\/([a-z-]+)(?:[/?#"'`]|\$\{)/g))
				if (retiradas.includes(m[1])) mal.push(`${relative(RAIZ, f)}: ${m[0]}`);
		}
		expect(mal).toEqual([]);
	});

	/* En Community la tabla manda también a rutas de pago que no están: allí es un 404, como debe. */
	it.skipIf(!ES_CLOUD)('la tabla de rutas de antes lleva a rutas que existen', () => {
		const tabla = readFileSync(join(APP, 'src/lib/rutas-antiguas.ts'), 'utf8');
		const pares = [...tabla.matchAll(/\['(\/[^']*)', '(\/[^']*)'\]/g)];
		expect(pares.length).toBeGreaterThan(20);
		const mal = pares.map((m) => m[2].replace(/\$\d/g, 'x')).filter((nueva) => !existe(nueva));
		expect(mal).toEqual([]);
	});
});

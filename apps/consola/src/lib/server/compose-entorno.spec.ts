// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Contrato entre el instalador y el compose del nodo: toda variable que instalar.sh deja
 * en el .env del nodo y que el código de la consola lee tiene que estar reenviada en el
 * servicio `consola` de despliegue/nodo/compose.yml. Compose no pasa al contenedor lo que
 * no lista, y una variable que no llega se lee como vacía sin que nada avise (pasó con
 * CONSOLA_NACE_CERRADA: un nodo nuevo nacía abierto en vez de cerrado).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const RAIZ = join(import.meta.dirname, '../../../../..');
const instalar = readFileSync(join(RAIZ, 'despliegue/nodo/instalar.sh'), 'utf8');
const compose = readFileSync(join(RAIZ, 'despliegue/nodo/compose.yml'), 'utf8');

/* Lo que instalar.sh escribe en el .env: el cuerpo del heredoc, los `echo` y fijar_env. */
function variablesDelEnv(): Set<string> {
	const v = new Set<string>();
	const cuerpo = instalar.match(/cat > "\$DIR\/\.env" <<FIN\n([\s\S]*?)\nFIN\n/);
	expect(cuerpo, 'no se encontró el heredoc del .env en instalar.sh').not.toBeNull();
	for (const l of cuerpo![1].split('\n')) {
		const m = l.match(/^([A-Z][A-Z0-9_]*)=/);
		if (m) v.add(m[1]);
	}
	for (const m of instalar.matchAll(/echo "([A-Z][A-Z0-9_]*)=[^"]*" >> "\$DIR\/\.env/g))
		v.add(m[1]);
	for (const m of instalar.matchAll(/^\s*fijar_env ([A-Z][A-Z0-9_]*) /gm)) v.add(m[1]);
	return v;
}

/* El bloque `environment:` del servicio consola, tal cual. */
function entornoDeConsola(): string {
	const i = compose.indexOf('\n  consola:\n');
	expect(i).toBeGreaterThan(-1);
	const resto = compose.slice(i + 1);
	const fin = resto.slice(1).search(/\n {2}[a-z][a-z-]*:\n/);
	const servicio = fin < 0 ? resto : resto.slice(0, fin + 1);
	const e = servicio.indexOf('\n    environment:\n');
	expect(e).toBeGreaterThan(-1);
	const cola = servicio.slice(e + 1);
	const f = cola.search(/\n {4}[a-z_]+:/);
	const bloque = cola.slice(0, f < 0 ? undefined : f + 1);
	return bloque.split('\n').slice(1).join('\n');
}

function ficheros(dir: string, salida: string[] = []): string[] {
	for (const n of readdirSync(dir)) {
		const p = join(dir, n);
		if (statSync(p).isDirectory()) ficheros(p, salida);
		else if (/\.(ts|svelte)$/.test(n) && !/\.(spec|test)\.ts$/.test(n)) salida.push(p);
	}
	return salida;
}

/* Las variables de entorno que lee el código de la consola. */
function variablesQueLee(): Set<string> {
	const v = new Set<string>();
	for (const f of ficheros(join(RAIZ, 'apps/consola/src'))) {
		const t = readFileSync(f, 'utf8');
		for (const m of t.matchAll(/\b(?:process\.)?env\.([A-Z][A-Z0-9_]*)\b/g)) v.add(m[1]);
	}
	return v;
}

describe('instalar.sh y compose.yml (servicio consola)', () => {
	const claves = new Set(
		[...entornoDeConsola().matchAll(/^ {6}([A-Z][A-Z0-9_]*):/gm)].map((m) => m[1])
	);

	it('lee bien el compose y el instalador', () => {
		expect(claves.size).toBeGreaterThan(30);
		expect(claves.has('DATABASE_URL')).toBe(true);
		expect(variablesDelEnv().has('CONSOLA_NACE_CERRADA')).toBe(true);
	});

	it('reenvía a la consola toda variable del .env que la consola lee', () => {
		const lee = variablesQueLee();
		const sinReenviar = [...variablesDelEnv()].filter((n) => lee.has(n) && !claves.has(n));
		expect(sinReenviar, 'faltan en el servicio consola de compose.yml').toEqual([]);
	});
});

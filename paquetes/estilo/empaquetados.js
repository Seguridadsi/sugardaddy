// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que Vite mete dentro del código construido no queda en node_modules: SvelteKit,
 * por ejemplo, va compilado dentro de build/ y npm prune lo quita de la imagen. El
 * SBOM de la imagen (syft) solo ve node_modules, así que esos paquetes no salían en
 * él (2026-11-27, docs/seguridad/actualizacion-componentes.md §2).
 *
 * Este plugin apunta, al construir, cada paquete del que entra algún fichero en el
 * resultado, y deja en `salida` un node_modules/<paquete>/package.json por cada uno,
 * solo con nombre, versión y licencia: lo que syft lee para listarlo. No lleva
 * código y no está en el camino de resolución de Node (va al lado de build/, no
 * encima), así que en marcha no cambia nada.
 */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const MARCA = '/node_modules/';

/* «/x/node_modules/@a/b/dist/c.js» → { raiz: «/x/node_modules/@a/b», nombre: «@a/b» }; el último node_modules manda. */
export function paqueteDe(id) {
	const limpio = id.replace(/^\0/, '').split('?')[0].replaceAll('\\', '/');
	const i = limpio.lastIndexOf(MARCA);
	if (i < 0) return null;
	const resto = limpio.slice(i + MARCA.length).split('/');
	const partes = resto[0]?.startsWith('@') ? resto.slice(0, 2) : resto.slice(0, 1);
	if (!partes.length || partes.some((p) => !p)) return null;
	const nombre = partes.join('/');
	return { raiz: limpio.slice(0, i + MARCA.length) + nombre, nombre };
}

/* Un registro por proceso: SvelteKit construye servidor y cliente en el mismo. */
const vistos = new Map();
let empezado = false;

export function empaquetados({ salida }) {
	return {
		name: 'sugardaddy-empaquetados',
		apply: 'build',
		buildStart() {
			if (empezado) return;
			empezado = true;
			vistos.clear();
			rmSync(salida, { recursive: true, force: true });
		},
		generateBundle() {
			for (const id of this.getModuleIds()) {
				const p = paqueteDe(id);
				if (!p || vistos.has(p.nombre)) continue;
				const fichero = join(p.raiz, 'package.json');
				if (!existsSync(fichero)) continue;
				try {
					const pkg = JSON.parse(readFileSync(fichero, 'utf8'));
					if (pkg.name === p.nombre && typeof pkg.version === 'string')
						vistos.set(p.nombre, { version: pkg.version, license: pkg.license });
				} catch {
					/* Un package.json roto no para la construcción: ese paquete no sale. */
				}
			}
		},
		closeBundle() {
			/* Siempre la carpeta, aunque no haya nada: el Dockerfile la copia. */
			mkdirSync(join(salida, 'node_modules'), { recursive: true });
			for (const [nombre, { version, license }] of vistos) {
				const dir = join(salida, 'node_modules', nombre);
				mkdirSync(dir, { recursive: true });
				const pkg = {
					name: nombre,
					version,
					...(typeof license === 'string' ? { license } : {}),
					description: 'Bundled into the build by Vite (not installed separately)'
				};
				writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg, null, 2) + '\n');
			}
		}
	};
}

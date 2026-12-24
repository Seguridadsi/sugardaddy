// SPDX-License-Identifier: AGPL-3.0-only
import { createRequire } from 'node:module';
import { dirname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';

/*
 * La misma función que usa resolve() de $app/paths. Kit no la exporta: se carga de su
 * carpeta, esté donde esté (npm la deja en la raíz o en apps/consola/node_modules).
 */
const kit = dirname(createRequire(import.meta.url).resolve('@sveltejs/kit/package.json'));
const { resolve_route } = (await import(
	/* @vite-ignore */ pathToFileURL(`${kit}/src/utils/routing.js`).href
)) as { resolve_route: (id: string, params: Record<string, string>) => string };
import { segmentoRuta } from './segmento-ruta';

describe('segmentoRuta (C43)', () => {
	it('lo que escribe el atacante no rompe resolve ni cambia adónde lleva el enlace', () => {
		for (const v of ['/root', 'admin/', 'a?b#c', 'a/b', 'ñandú', '%2F']) {
			const ruta = resolve_route('/incidents/[ioc]', { ioc: segmentoRuta(v) }) as string;
			const u = new URL(ruta, 'https://nodo.prueba');
			expect(u.pathname.split('/')).toHaveLength(3);
			expect(u.search).toBe('');
			expect(u.hash).toBe('');
			expect(decodeURIComponent(u.pathname.split('/')[2])).toBe(v);
		}
	});
});

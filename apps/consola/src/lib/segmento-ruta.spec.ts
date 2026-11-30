import { describe, expect, it } from 'vitest';
// @ts-expect-error: sin tipos; es la misma función que usa resolve() de $app/paths.
import { resolve_route } from '../../../../node_modules/@sveltejs/kit/src/utils/routing.js';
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

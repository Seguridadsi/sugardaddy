// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { paqueteDe } from './empaquetados.js';

describe('paqueteDe', () => {
	it('saca el paquete del último node_modules', () => {
		expect(paqueteDe('/src/node_modules/@sveltejs/kit/src/runtime/server/index.js')).toEqual({
			raiz: '/src/node_modules/@sveltejs/kit',
			nombre: '@sveltejs/kit'
		});
		expect(paqueteDe('/src/node_modules/a/node_modules/devalue/index.js')?.nombre).toBe('devalue');
	});
	it('limpia los id virtuales y las consultas de Vite', () => {
		expect(paqueteDe('\0/src/node_modules/clsx/dist/clsx.mjs?commonjs-proxy')?.nombre).toBe('clsx');
	});
	it('no da nada fuera de node_modules', () => {
		expect(paqueteDe('/src/apps/consola/src/routes/+page.svelte')).toBeNull();
		expect(paqueteDe('/src/node_modules/@scope/')).toBeNull();
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Detalles de pantalla del repaso de KEBAPS como un cliente (2026-12-03). Se
 * comprueban sobre el código de las páginas, sin comentarios, como en
 * cumplimiento.spec.ts: la consola no tiene banco de pruebas de componentes.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const raiz = fileURLToPath(new URL('../', import.meta.url));
const fuente = (f: string) =>
	readFileSync(raiz + f, 'utf8')
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/<!--[\s\S]*?-->/g, '');

describe('pantallas tras el repaso de KEBAPS', () => {
	it('los códigos internos (requisito.no-cumple…) no se pintan: van solo en el title', () => {
		for (const f of [
			'routes/sensors/+page.svelte',
			'routes/targets/[id]/+page.svelte',
			'routes/decoys/new/[modulo]/+page.svelte'
		]) {
			const t = fuente(f);
			expect(t, f).not.toMatch(/>\{\w+\.codigo\}</);
			expect(t, f).toMatch(/title=\{`Support code: \$\{\w+\.codigo\}`\}/);
		}
	});

	it('el ejemplo del identificador sale de la propia trampa, no de «ssh-fs02»', () => {
		const t = fuente('routes/decoys/new/[modulo]/+page.svelte');
		expect(t).not.toMatch(/fs02/);
		expect(t).toMatch(/placeholder=\{idPropuesto\}/);
	});

	it('un desplegable sin default empieza en su primera opción', () => {
		expect(fuente('lib/components/FormularioParametros.svelte')).toMatch(
			/valores\[k\] \?\? c\.default \?\? c\.enum\?\.\[0\] \?\? ''/
		);
	});

	it('los pasos a mano solo nombran el script cuando hay uno', () => {
		const t = fuente('routes/decoys/[id]/+page.svelte');
		const i = t.indexOf('Run the script on');
		expect(i).toBeGreaterThan(-1);
		expect(t.slice(i - 200, i)).toMatch(/p\.formatos\.some\(\(f\) => SCRIPTS\.includes\(f\)\)/);
		expect(t).toMatch(/Follow the steps below on \{destino\}/);
	});
});

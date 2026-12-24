// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Un spec que usa la base de datos se llama *-base.spec.ts (vite.config.ts): esos van de uno en
 * uno porque comparten Postgres; los demás se reparten entre procesos y chocarían con ellos.
 * Aquí se mira que ningún spec con otro nombre abra la base por la vía de siempre (leer el .env
 * y mirar `hayBase`).
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const raiz = join(import.meta.dirname, '..', '..');

function specs(dir: string): string[] {
	return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
		e.isDirectory()
			? specs(join(dir, e.name))
			: e.name.endsWith('.spec.ts')
				? [join(dir, e.name)]
				: []
	);
}

describe('los specs con base se llaman *-base.spec.ts', () => {
	it('ninguno con otro nombre lee el .env ni mira hayBase', () => {
		const mal = specs(raiz)
			.filter((f) => !f.endsWith('-base.spec.ts') && !f.endsWith('pruebas-base-nombre.spec.ts'))
			.filter((f) => /\bhayBase\b|readFileSync\(\s*['"]\.env['"]/.test(readFileSync(f, 'utf8')))
			.map((f) => relative(raiz, f));
		expect(mal).toEqual([]);
	});

	it('hay specs con base y el patrón los encuentra', () => {
		expect(specs(raiz).filter((f) => f.endsWith('-base.spec.ts')).length).toBeGreaterThan(50);
	});
});

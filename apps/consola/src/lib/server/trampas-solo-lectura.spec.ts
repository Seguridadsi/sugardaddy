// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Ninguna trampa corre con la raíz escribible (aud. 14-dic #172): lo que
 * escribe va a su carpeta de registros.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const trampas = join(process.cwd(), '../../modulos/trampas');

describe('aislamiento de las trampas', () => {
	it('ninguna declara soloLectura: false', () => {
		const escribibles = readdirSync(trampas).filter((d) => {
			try {
				return /soloLectura:\s*false/.test(readFileSync(join(trampas, d, 'trampa.yaml'), 'utf8'));
			} catch {
				return false;
			}
		});
		expect(escribibles).toEqual([]);
	});
});

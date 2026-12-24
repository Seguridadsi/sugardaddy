// SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { logoValido, MAX_LOGO_BYTES } from './logo-valido';

const huella = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const png = Buffer.from('89504e470d0a1a0a00', 'hex');

describe('logoValido', () => {
	it('acepta una imagen de tipo permitido cuya huella coincide', () => {
		const l = { tipo: 'image/png', datos: png.toString('base64') };
		expect(logoValido(l, huella(png))).toEqual(l);
	});

	it('rechaza huella distinta, tipo no permitido (svg, html) y formas raras', () => {
		const datos = png.toString('base64');
		expect(logoValido({ tipo: 'image/png', datos }, huella(Buffer.from('x')))).toBeNull();
		expect(logoValido({ tipo: 'image/svg+xml', datos }, huella(png))).toBeNull();
		expect(logoValido({ tipo: 'text/html', datos }, huella(png))).toBeNull();
		expect(logoValido({ tipo: 'image/png', datos: 5 }, huella(png))).toBeNull();
		expect(logoValido({ tipo: ['image/png'], datos }, huella(png))).toBeNull();
		expect(logoValido(null, huella(png))).toBeNull();
		expect(logoValido('png', huella(png))).toBeNull();
		expect(logoValido({ tipo: 'image/png', datos: '' }, huella(Buffer.alloc(0)))).toBeNull();
	});

	it('rechaza una imagen por encima del tope aunque su huella sea la firmada', () => {
		const grande = Buffer.alloc(MAX_LOGO_BYTES + 1, 1);
		expect(
			logoValido({ tipo: 'image/png', datos: grande.toString('base64') }, huella(grande))
		).toBeNull();
		const justo = Buffer.alloc(MAX_LOGO_BYTES, 1);
		expect(
			logoValido({ tipo: 'image/png', datos: justo.toString('base64') }, huella(justo))
		).not.toBeNull();
	});
});

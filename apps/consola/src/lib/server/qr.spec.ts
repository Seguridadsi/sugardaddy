// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El generador de QR. Las huellas de abajo son de códigos que se comprobaron
 * leyéndolos con un lector de verdad (zxing-cpp) al escribir qr.ts: si cambian,
 * vuelve a comprobar que se leen antes de actualizarlas.
 */
import { createHash } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { crc32, matrizQr, qrDataUri, qrPng, qrSvg, qrSvgImprimible } from './qr';

const huella = (m: boolean[][]) =>
	createHash('sha256')
		.update(m.map((f) => f.map((b) => (b ? 1 : 0)).join('')).join('\n'))
		.digest('hex');

const OTPAUTH =
	'otpauth://totp/Sugardaddy:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Sugardaddy&algorithm=SHA1&digits=6&period=30';

describe('QR', () => {
	it('elige la versión más pequeña que cabe (corrección M)', () => {
		expect(matrizQr('hi')).toHaveLength(21);
		expect(matrizQr('x'.repeat(40))).toHaveLength(29);
		expect(matrizQr(OTPAUTH)).toHaveLength(49);
		expect(matrizQr('w'.repeat(200))).toHaveLength(57);
		expect(() => matrizQr('w'.repeat(300))).toThrow();
	});

	it('pone los tres buscadores y el patrón de tiempo', () => {
		const m = matrizQr('hi');
		const n = m.length;
		for (const [x, y] of [
			[0, 0],
			[n - 7, 0],
			[0, n - 7]
		]) {
			expect(m[y].slice(x, x + 7)).toEqual(Array(7).fill(true));
			expect(m[y + 1].slice(x, x + 7)).toEqual([true, false, false, false, false, false, true]);
			expect(m[y + 3].slice(x, x + 7)).toEqual([true, false, true, true, true, false, true]);
		}
		for (let i = 8; i < n - 8; i++) expect(m[6][i]).toBe(i % 2 === 0);
		/* El módulo oscuro fijo. */
		expect(m[n - 8][8]).toBe(true);
	});

	it('da siempre la misma matriz (comprobada con un lector)', () => {
		expect(huella(matrizQr(OTPAUTH))).toBe(
			'5a75c1602bc8dfec86fbc3b2db58fa93df080dfa7bf721a6befc6386d36929ff'
		);
		expect(huella(matrizQr('w'.repeat(200)))).toBe(
			'8c9fdd4ce3270b999e82bb4818058cca051430a6dbb26a2195496650239f92e5'
		);
	});

	it('sale como PNG de 1 bit con los mismos módulos que la matriz (H49)', () => {
		const url = 'https://rele.example/b/k' + 'A'.repeat(64);
		const png = Buffer.from(qrPng(url, 3));
		expect([...png.subarray(0, 8)]).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
		/* El vector de siempre del CRC-32. */
		expect(crc32(new TextEncoder().encode('123456789'))).toBe(0xcbf43926);
		/* Los trozos, con su CRC bueno. */
		const trozos: { tipo: string; datos: Buffer }[] = [];
		for (let i = 8; i < png.length;) {
			const n = png.readUInt32BE(i);
			const tipo = png.toString('ascii', i + 4, i + 8);
			const datos = png.subarray(i + 8, i + 8 + n);
			expect(png.readUInt32BE(i + 8 + n), tipo).toBe(crc32(png.subarray(i + 4, i + 8 + n)));
			trozos.push({ tipo, datos });
			i += 12 + n;
		}
		expect(trozos.map((t) => t.tipo)).toEqual(['IHDR', 'IDAT', 'IEND']);
		const m = matrizQr(url);
		const lado = (m.length + 8) * 3;
		expect(trozos[0].datos.readUInt32BE(0)).toBe(lado);
		expect(trozos[0].datos[8]).toBe(1);
		const crudo = inflateSync(trozos[1].datos);
		const porFila = Math.ceil(lado / 8) + 1;
		expect(crudo.length).toBe(porFila * lado);
		const negro = (x: number, y: number) =>
			((crudo[y * porFila + 1 + (x >> 3)] >> (7 - (x & 7))) & 1) === 0;
		for (let y = 0; y < m.length; y++)
			for (let x = 0; x < m.length; x++) {
				expect(negro((x + 4) * 3 + 1, (y + 4) * 3 + 1)).toBe(m[y][x]);
			}
		/* El margen, blanco. */
		for (let x = 0; x < lado; x++) expect(negro(x, 0)).toBe(false);
	});

	it('sale como SVG de tamaño de impresión', () => {
		const svg = qrSvgImprimible('hi');
		expect(svg).toMatch(/^<svg width="40mm" height="40mm" xmlns=/);
		expect(svg).toContain('viewBox="0 0 29 29"');
	});

	it('sale como SVG con margen, y como imagen data:', () => {
		const svg = qrSvg('hi');
		expect(svg).toContain('viewBox="0 0 29 29"');
		expect(svg).not.toMatch(/<script/i);
		expect(qrDataUri('hi')).toMatch(/^data:image\/svg\+xml;base64,/);
	});
});

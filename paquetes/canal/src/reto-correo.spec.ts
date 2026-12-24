// SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { buscarNonce, cumpleReto, leerReto, resolverReto, sha256 } from './reto-correo.ts';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const ceros = (h: Buffer) => {
	let n = 0;
	for (const b of h) {
		if (b === 0) n += 8;
		else return n + Math.clz32(b) - 24;
	}
	return n;
};
const reto = (d: object) =>
	`r1.${Buffer.from(JSON.stringify(d)).toString('base64url')}.firma-de-prueba`;
const R = reto({ p: 'alta', i: 'AAAAAAAAAAAAAAAAAAAAAA', c: 2e12, b: 12 });

describe('reto de correo: prueba de trabajo', () => {
	it('el SHA-256 en JS puro coincide con el de Node en todos los largos de bloque', () => {
		for (let n = 0; n < 300; n++) {
			const m = Buffer.from('x'.repeat(n) + 'ñ');
			expect(hex(sha256(m)), String(n)).toBe(createHash('sha256').update(m).digest('hex'));
		}
	});

	it('el nonce que encuentra cumple con el hash de Node, y uno cualquiera no', async () => {
		const n = await resolverReto(R, 12, 1000);
		expect(cumpleReto(R, n, 12)).toBe(true);
		expect(ceros(createHash('sha256').update(`${R}.${n}`).digest())).toBeGreaterThanOrEqual(12);
		/* El primero que vale es el que da buscarNonce: los anteriores no valen. */
		expect(buscarNonce(R, 12)).toBe(n);
		const otro = String(Number(n) - 1);
		expect(cumpleReto(R, otro, 12)).toBe(
			ceros(createHash('sha256').update(`${R}.${otro}`).digest()) >= 12
		);
		expect(cumpleReto(R, `${n} `, 12)).toBe(false);
		expect(cumpleReto(R, '-1', 0)).toBe(false);
	});

	it('lee el reto y rechaza lo que no es uno', () => {
		expect(leerReto(R)).toMatchObject({ p: 'alta', b: 12 });
		expect(leerReto(reto({ p: 'otra', i: 'AAAAAAAAAAAAAAAAAAAAAA', c: 1, b: 1 }))).toBeNull();
		expect(leerReto(reto({ p: 'alta', i: 'AAAAAAAAAAAAAAAAAAAAAA', c: 1, b: 33 }))).toBeNull();
		expect(leerReto('r2.e30.x')).toBeNull();
		expect(leerReto(7)).toBeNull();
		expect(leerReto('r1.' + 'A'.repeat(500) + '.x')).toBeNull();
	});
});

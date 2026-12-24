// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it, vi } from 'vitest';

vi.mock('./db', () => ({ db: {}, schema: {} }));
vi.mock('./sensor', () => ({ MOTIVO_REPETIDO: 'r', MOTIVO_DUPLICADO: 'd' }));
vi.mock('#lib/server/entorno.ts', () => ({ env: {} }));

const { mismoEvento, idDeLinea } = await import('./repetidos-rotos');
const { enmascararLinea, mascara } = await import('./credenciales-protegidas');

const ID = '5fb9be81-5f32-8c2a-8a0d-df57e111df76';
const linea = (anterior: string, detalle: Record<string, unknown>, extra = {}) =>
	JSON.stringify({
		version: 2,
		id: ID,
		trampa: { id: 'cowrie01' },
		hashAnterior: anterior,
		...extra,
		detalle
	});

describe('repetidos que la 0077 no reclasificó', () => {
	it('el mismo evento con otro hashAnterior y la contraseña tapada', () => {
		const e = linea('aaa', { password: 'Primavera2026', usuario: 'root' });
		const q = enmascararLinea(linea('bbb', { password: 'Primavera2026', usuario: 'root' }));
		expect(mismoEvento(q, e)).toBe(true);
		expect(idDeLinea(q)).toBe(ID);
	});

	it('la máscara de antes por texto, que no era JSON', () => {
		const e = linea('aaa', { usuario: 'root' }, { password: '\\Primavera2026' });
		const escrita = JSON.stringify('\\Primavera2026').slice(1, -1);
		const q = linea('bbb', { usuario: 'root' }).replace(
			'"detalle"',
			`"password":"${mascara(escrita)}","detalle"`
		);
		expect(() => JSON.parse(q)).toThrow();
		expect(
			mismoEvento(q, e.replace(/"password":"[^]*?","detalle"/, `"password":"${escrita}","detalle"`))
		).toBe(true);
	});

	it('una lista que va como [encrypted]', () => {
		const e = linea('aaa', { ntlm_hash: ['x', 'y'] });
		const q = enmascararLinea(linea('bbb', { ntlm_hash: ['x', 'y'] }));
		expect(mismoEvento(q, e)).toBe(true);
	});

	it('otra contraseña u otro campo distinto siguen contando', () => {
		const e = linea('aaa', { password: 'Primavera2026', usuario: 'root' });
		expect(
			mismoEvento(enmascararLinea(linea('b', { password: 'Otoño-2026-xx', usuario: 'root' })), e)
		).toBe(false);
		expect(
			mismoEvento(enmascararLinea(linea('b', { password: 'Primavera2026', usuario: 'admin' })), e)
		).toBe(false);
	});
});

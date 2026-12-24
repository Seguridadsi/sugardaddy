// SPDX-License-Identifier: AGPL-3.0-only
/* Lo que caduca en el nodo (caducidades.ts): lo puro. */
import { describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: {} }));
vi.mock('$app/env', () => ({ building: true, dev: true }));

const c = await import('./caducidades');
const DIA = 86_400_000;
const AHORA = Date.parse('2026-12-02T12:00:00Z');
const en = (d: number) => new Date(AHORA + d * DIA);

describe('estado', () => {
	it('caducado, urgente a 7, pronto a 30 (a 14 si se renueva sola), bien', () => {
		expect(c.estado({ caduca: en(-1), renuevaSola: false }, AHORA)).toBe('caducado');
		expect(c.estado({ caduca: en(5), renuevaSola: true }, AHORA)).toBe('urgente');
		expect(c.estado({ caduca: en(20), renuevaSola: false }, AHORA)).toBe('pronto');
		expect(c.estado({ caduca: en(20), renuevaSola: true }, AHORA)).toBe('bien');
		expect(c.estado({ caduca: en(40), renuevaSola: false }, AHORA)).toBe('bien');
		expect(c.diasQueFaltan({ caduca: en(3) }, AHORA)).toBe(3);
	});
});

describe('finPem y token', () => {
	it('un PEM que no es certificado no da fecha', () => {
		expect(c.finPem('no es un certificado')).toBeNull();
	});
	it('el token del registro no se renueva solo y dice qué hacer', () => {
		const t = c.tokenRegistro(en(10));
		expect(t).toMatchObject({ clave: 'caducidad:registro', renuevaSola: false });
		expect(t.remedio).toMatch(/new install line/);
	});
});

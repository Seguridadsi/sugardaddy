// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { finDeSoporte, finDeSoporteTexto, mesDePublicacion, textoMesAnio } from './soporte';

describe('fin del periodo de soporte (mes de publicación + 60 meses)', () => {
	it('una versión de noviembre de 2026 acaba en noviembre de 2031', () => {
		expect(finDeSoporte('2026-11-30T17:20:13+01:00')).toEqual({ anio: 2031, mes: 11 });
		expect(finDeSoporteTexto('2026-11-30T17:20:13+01:00')).toBe('11/2031');
	});

	it('usa el mes del manifiesto, no el de UTC', () => {
		/* 00:30 en Madrid del 1 de diciembre es aún 30 de noviembre en UTC. */
		expect(finDeSoporteTexto('2026-12-01T00:30:00+01:00')).toBe('12/2031');
	});

	it('enero y diciembre no se salen del año', () => {
		expect(finDeSoporteTexto('2027-01-15')).toBe('01/2032');
		expect(finDeSoporteTexto('2027-12')).toBe('12/2032');
	});

	it('una Date se lee en UTC', () => {
		expect(finDeSoporte(new Date('2026-11-30T23:30:00Z'))).toEqual({ anio: 2031, mes: 11 });
		expect(finDeSoporte(new Date('2026-02-01T00:00:00Z'))).toEqual({ anio: 2031, mes: 2 });
	});

	it('una fecha que no vale no da fin', () => {
		for (const x of ['', 'noviembre', '2026-13-01', '2026-00', '26-11-01', '2026-11-30x'])
			expect(finDeSoporte(x)).toBeNull();
		expect(finDeSoporte(new Date('no'))).toBeNull();
		expect(mesDePublicacion('2026-11-')).toBeNull();
	});

	it('MM/AAAA con cero delante', () => {
		expect(textoMesAnio({ anio: 2031, mes: 3 })).toBe('03/2031');
	});
});

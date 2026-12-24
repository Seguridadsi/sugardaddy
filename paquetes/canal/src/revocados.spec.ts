// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import {
	MAX_REVOCADOS,
	delegacionRevocada,
	leerRevocados,
	revocadosParaFirmar
} from './revocados.ts';
import {
	firmarDelegacion,
	firmarLicencia,
	firmarLicenciaDelegada,
	verificarLicencia
} from './licencia.ts';
import { generarClaves } from './index.ts';
import { huellaTexto } from './transparencia.ts';
import { MAX_VERSION_NODOS, tamanoParaNodos } from './instalador.ts';

describe('lista de revocación en la versión firmada', () => {
	const h = huellaTexto('{"tipo":"delegacion-catalogo"}');
	const otra = 'c'.repeat(64);

	it('huellaTexto es el sha256 en hex del texto, como en Go', () => {
		expect(h).toMatch(/^[0-9a-f]{64}$/);
		expect(huellaTexto('')).toBe(
			'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
		);
	});

	it('se lee también el nombre de antes (partnersRetirados), unido y limpio', () => {
		expect(leerRevocados({ revocados: [h, 'basura'], partnersRetirados: [otra, h] })).toEqual(
			[h, otra].sort()
		);
		expect(leerRevocados({ partnersRetirados: [h] })).toEqual([h]);
		expect(leerRevocados(null)).toEqual([]);
	});

	it('sin fichero se hereda la lista anterior (con el nombre de antes); con fichero, esa entera', () => {
		expect(revocadosParaFirmar(undefined, { partnersRetirados: [h, 'basura'] })).toEqual({
			ok: true,
			lista: [h],
			heredada: true
		});
		expect(revocadosParaFirmar(undefined, null)).toEqual({ ok: true, lista: [], heredada: true });
		expect(revocadosParaFirmar(JSON.stringify([otra, h, h]), { revocados: [h] })).toEqual({
			ok: true,
			lista: [h, otra].sort(),
			heredada: false
		});
		/* Para vaciarla hace falta decirlo: un fichero con []. */
		expect(revocadosParaFirmar('[]', { revocados: [h] })).toEqual({
			ok: true,
			lista: [],
			heredada: false
		});
	});

	it('un fichero mal hecho para la firma en vez de saltarse huellas', () => {
		for (const mal of ['no', '{}', JSON.stringify([h, 'ABC']), JSON.stringify([h.toUpperCase()])])
			expect(revocadosParaFirmar(mal, null).ok, mal).toBe(false);
	});

	it('con tope propio: pasado, para la firma (heredada o de fichero); en el tope, cabe de sobra', () => {
		const n = (k: number) => Array.from({ length: k }, (_, i) => huellaTexto(String(i))).sort();
		const justas = n(MAX_REVOCADOS);
		expect(revocadosParaFirmar(JSON.stringify(justas), null)).toMatchObject({ ok: true });
		expect(revocadosParaFirmar(undefined, { revocados: justas })).toMatchObject({ ok: true });
		const demasiadas = n(MAX_REVOCADOS + 1);
		for (const r of [
			revocadosParaFirmar(JSON.stringify(demasiadas), null),
			revocadosParaFirmar(undefined, { revocados: demasiadas })
		])
			expect(r).toEqual({
				ok: false,
				motivo: expect.stringContaining(`more than ${MAX_REVOCADOS}`)
			});
		/* Repetidas no cuentan dos veces. */
		expect(revocadosParaFirmar(JSON.stringify([...justas, ...justas]), null)).toMatchObject({
			ok: true
		});
		/*
		 * Llena y con los dos nombres (publicacion.ts la escribe dos veces para los nodos de
		 * antes), mide menos de dos quintas partes de lo que cabe en la versión de los nodos.
		 */
		const mide = tamanoParaNodos({
			release: JSON.stringify({ revocados: justas, partnersRetirados: justas }),
			firma: ''
		});
		expect(mide).toBeLessThan((MAX_VERSION_NODOS * 2) / 5);
	});
});

describe('licencia de un MSP o del registro con el certificado revocado', () => {
	const kino = generarClaves();
	const msp = generarClaves();
	const ahora = Date.now();
	const licencia = {
		tipo: 'licencia' as const,
		version: 1 as const,
		cliente: 'acme',
		nodo: 'n1',
		nodoClave: msp.publica,
		marca: 'm',
		modulos: ['smb'],
		emitida: new Date(ahora).toISOString(),
		caduca: new Date(ahora + 86400_000).toISOString()
	};
	const cert = firmarDelegacion(kino.privada, {
		tipo: 'delegacion-licencias',
		version: 1,
		msp: 'registro',
		clavePublica: msp.publica,
		modulos: ['smb'],
		emitida: new Date(ahora).toISOString(),
		caduca: new Date(ahora + 86400_000).toISOString()
	});
	const delegada = firmarLicenciaDelegada(msp.privada, licencia, cert);

	it('sigue siendo auténtica, pero su certificado está en la lista', () => {
		expect(verificarLicencia(kino.publica, delegada, ahora)).toMatchObject({ ok: true });
		expect(delegacionRevocada(delegada, [])).toBe(false);
		expect(delegacionRevocada(delegada, ['b'.repeat(64)])).toBe(false);
		expect(delegacionRevocada(delegada, [huellaTexto(cert.delegacion)])).toBe(true);
	});

	it('una licencia de SeguridadSI, sin certificado, no la alcanza la lista', () => {
		const directa = firmarLicencia(kino.privada, licencia);
		expect(delegacionRevocada(directa, [huellaTexto(cert.delegacion)])).toBe(false);
	});
});

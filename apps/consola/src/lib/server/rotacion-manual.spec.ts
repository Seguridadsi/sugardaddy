// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El script de sustituir de la rotación a mano (rotacion-manual.ts), sin base de datos: en qué
 * lenguaje sale según la ruta, que comprueba que el fichero sigue siendo el nuestro antes de
 * tocarlo y que una ruta con comillas no rompe el literal.
 */
import { describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: {} }));
vi.mock('$app/env', () => ({ building: false, dev: true }));
vi.mock('./db', () => ({ db: {}, schema: {} }));
const { formatoDeRotacion, scriptRotacion } = await import('./rotacion-manual');

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const datos = (ubicacion: string) => ({
	trampa: 'Payroll',
	colocacion: 'col-abcdefghijklmnop',
	ubicacion,
	shaAnterior: A,
	shaNuevo: B,
	contenido: 'UEsDBAo=',
	generado: '2026-11-26T10:00:00.000Z'
});

describe('rotación a mano: el script de sustituir', () => {
	it('el nombre de la trampa queda dentro del comentario', () => {
		for (const formato of ['sh', 'ps1'] as const) {
			const d = datos(formato === 'sh' ? '/srv/a.docx' : 'C:\\datos\\a.docx');
			const t = scriptRotacion(formato, { ...d, trampa: 'uno\r\ndos\u2028tres' });
			expect(t).toContain('uno dos tres');
		}
	});

	it('elige el lenguaje por la ruta y no sale sin ruta absoluta', () => {
		expect(formatoDeRotacion('C:\\Users\\Public\\Nomina.docx')).toBe('ps1');
		expect(formatoDeRotacion('\\\\fs01\\nominas\\Nomina.docx')).toBe('ps1');
		expect(formatoDeRotacion('/srv/share/Nomina.docx')).toBe('sh');
		expect(formatoDeRotacion('(not recorded)')).toBeNull();
		expect(formatoDeRotacion('Nomina.docx')).toBeNull();
		expect(formatoDeRotacion('/srv/share/')).toBeNull();
		expect(formatoDeRotacion('/srv/a\nb.docx')).toBeNull();
	});

	it('PowerShell: comprueba el SHA-256 de lo puesto antes de sustituirlo', () => {
		const t = scriptRotacion('ps1', datos("\\\\fs01\\it's\\Nomina.docx"))!;
		expect(t).toContain("$ruta = '\\\\fs01\\it''s\\Nomina.docx'");
		expect(t).toContain(`$anterior = '${A}'`);
		const compara = t.indexOf('if ($actual -ne $anterior)');
		const mueve = t.indexOf('Move-Item');
		expect(compara).toBeGreaterThan(0);
		expect(mueve).toBeGreaterThan(compara);
		expect(t).toContain('exit 3');
		/* El de la otra plataforma no sale para esta ruta. */
		expect(scriptRotacion('sh', datos('\\\\fs01\\x\\a.docx'))).toBeNull();
	});

	it('sh: lo mismo, con la ruta entre comillas simples y la fecha del viejo', () => {
		const t = scriptRotacion('sh', datos("/srv/it's/Nomina.docx"))!;
		expect(t.startsWith('#!/bin/sh')).toBe(true);
		expect(t).toContain("ruta='/srv/it'\\''s/Nomina.docx'");
		expect(t.indexOf('!= "$anterior"')).toBeLessThan(t.indexOf('mv -f'));
		expect(t).toContain('touch -r "$ruta" "$tmp"');
	});

	it('no sale con un resumen o un contenido que no son lo esperado', () => {
		expect(scriptRotacion('sh', { ...datos('/srv/a.docx'), shaAnterior: 'x' })).toBeNull();
		expect(scriptRotacion('sh', { ...datos('/srv/a.docx'), contenido: "a'b" })).toBeNull();
	});
});

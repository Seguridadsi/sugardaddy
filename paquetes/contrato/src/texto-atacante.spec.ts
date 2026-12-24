// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { llevaCaracteresOcultos, verTexto, verTextoAtacante } from './texto-atacante.ts';

describe('verTextoAtacante', () => {
	const casos: [string, string, string][] = [
		['texto normal', 'root', 'root'],
		['vacío', '', ''],
		['RLO en un nombre de fichero', 'informe\u202Efdp.exe', 'informe‹U+202E›fdp.exe'],
		['LRO, RLE, LRE, PDF', 'a\u202A\u202B\u202C\u202Db', 'a‹U+202A›‹U+202B›‹U+202C›‹U+202D›b'],
		['aislados de dirección', '\u2066x\u2067y\u2068z\u2069', '‹U+2066›x‹U+2067›y‹U+2068›z‹U+2069›'],
		['marcas LRM, RLM, ALM', 'a\u200Eb\u200Fc\u061Cd', 'a‹U+200E›b‹U+200F›c‹U+061C›d'],
		['ancho cero', 'ad\u200Bmin\u2060', 'ad‹U+200B›min‹U+2060›'],
		['BOM / ZWNBSP', '\uFEFFroot', '‹U+FEFF›root'],
		['guion blando', 'a\u00ADb', 'a‹U+00AD›b'],
		['ESC y NUL', '\u001b[2J\u0000', '‹U+001B›[2J‹U+0000›'],
		['DEL', 'a\u007Fb', 'a‹U+007F›b'],
		['C1 (NEL y CSI)', 'a\u0085b\u009Bc', 'a‹U+0085›b‹U+009B›c'],
		['separadores de línea y párrafo', 'a\u2028b\u2029c', 'a‹U+2028›b‹U+2029›c'],
		['etiquetas Unicode (plano 14)', 'x\u{E0041}y', 'x‹U+E0041›y'],
		['sustituto suelto', 'a\uD800b', 'a‹U+D800›b'],
		['salto y tabulador, de una línea', 'a\nb\tc\r', 'a‹U+000A›b‹U+0009›c‹U+000D›'],
		['emoji con ZWJ: se parte y se ve', '👨\u200D👩', '👨‹U+200D›👩'],
		['emoji simple intacto', '🔥 hola', '🔥 hola'],
		['árabe legítimo intacto', 'مرحبا بالعالم', 'مرحبا بالعالم'],
		['hebreo legítimo intacto', 'שלום', 'שלום'],
		['cirílico, CJK y acentos intactos', 'пароль 密码 contraseña', 'пароль 密码 contraseña']
	];
	it.each(casos)('%s', (_n, entrada, salida) => {
		expect(verTextoAtacante(entrada)).toBe(salida);
	});

	it('multilinea conserva \\n y \\t, convierte \\r\\n y marca el resto', () => {
		expect(verTextoAtacante('a\r\nb\tc\rd\u202Ee', { multilinea: true })).toBe(
			'a\nb\tc‹U+000D›d‹U+202E›e'
		);
	});

	it('lo ya marcado no lleva ocultos y no cambia al repasarlo', () => {
		const una = verTextoAtacante('a\u202Eb');
		expect(verTextoAtacante(una)).toBe(una);
		expect(llevaCaracteresOcultos(una)).toBe(false);
	});

	it('llevaCaracteresOcultos', () => {
		expect(llevaCaracteresOcultos('a\u200Bb')).toBe(true);
		expect(llevaCaracteresOcultos('abc')).toBe(false);
		expect(llevaCaracteresOcultos('')).toBe(false);
	});

	it('verTexto deja intacto lo que no es cadena', () => {
		expect(verTexto(null)).toBe(null);
		expect(verTextoAtacante(undefined)).toBe('');
		expect(verTexto(5)).toBe(5);
		expect(verTexto('a\u202Eb')).toBe('a‹U+202E›b');
	});
});

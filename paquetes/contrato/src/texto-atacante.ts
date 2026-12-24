// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Texto de un atacante, para pintarlo en una vista HTML (consola y central).
 *
 * Svelte ya escapa el HTML; esto es otra cosa: un nombre de fichero con U+202E
 * (right-to-left override) se lee al revés, un comando con U+200B o U+2060 esconde
 * letras, un U+0085 o un U+2028 parten la línea, un ESC mueve un terminal si alguien
 * copia el texto. El dato guardado no se toca (es evidencia, y las exportaciones
 * —CSV, JSON, API, SIEM— llevan el dato crudo): se cambia solo al MOSTRAR.
 *
 * Qué se marca: C0 (U+0000-001F), DEL, C1 (U+0080-009F), separadores de línea y
 * párrafo (U+2028, U+2029), todo carácter de formato \p{Cf} (marcas y controles de
 * dirección U+200E-200F, U+202A-202E, U+2066-2069, U+061C; ancho cero U+200B-200D,
 * U+2060-2064; U+FEFF; U+00AD; etiquetas U+E0000-E007F…) y sustitutos sueltos.
 *
 * Cómo se marca: nada se borra en silencio. Cada carácter sale como «‹U+202E›»
 * (el punto de código, en hexadecimal de al menos cuatro cifras), una forma visible
 * e inequívoca que el analista puede buscar. La misma en todas las vistas.
 *
 * Decisiones:
 *  - U+200D (unión de ancho cero) y U+200F/U+200E/U+061C (marcas de dirección) se
 *    marcan también: en un campo del atacante no hay forma de distinguir un emoji
 *    compuesto o un texto árabe/hebreo legítimo de un disfraz. Un emoji con ZWJ sale
 *    partido por marcadores; las letras árabes, hebreas o cirílicas, que no son
 *    caracteres de formato, no se tocan.
 *  - Por defecto es texto de una línea (celdas, etiquetas): también se marcan el
 *    tabulador y los saltos, que ahí se verían como un espacio. Con `multilinea` se
 *    conservan \n y \t (y \r\n) para las vistas con saltos reales (<pre>, terminal).
 *  - Un atacante puede escribir a mano «‹U+202E›»: no se puede evitar sin cambiar
 *    la forma de todo el texto; el dato crudo sigue disponible para quien dude.
 */

const A_MARCAR = /[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/gu;

export function marcaDe(c: string): string {
	return `\u2039U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}\u203A`;
}

export type OpcionesTexto = {
	/* Conserva \n, \r\n y \t (vistas con saltos reales). Por omisión se marcan. */
	multilinea?: boolean;
};

/* El texto del atacante con lo invisible o peligroso hecho visible. Sin dato, vacío. */
export function verTextoAtacante(
	valor: string | null | undefined,
	opciones: OpcionesTexto = {}
): string {
	if (!valor) return '';
	if (opciones.multilinea) {
		return valor
			.replace(/\r\n/g, '\n')
			.replace(A_MARCAR, (c) => (c === '\n' || c === '\t' ? c : marcaDe(c)));
	}
	return valor.replace(A_MARCAR, marcaDe);
}

/* Lo mismo para algo que puede no ser texto (null, número): se deja como está. */
export function verTexto<T>(valor: T, opciones?: OpcionesTexto): T | string {
	return typeof valor === 'string' ? verTextoAtacante(valor, opciones) : valor;
}

/* ¿Lleva algo que se marcaría? Para avisar sin recorrer el texto dos veces. */
export function llevaCaracteresOcultos(valor: string): boolean {
	return new RegExp(A_MARCAR.source, 'u').test(valor);
}

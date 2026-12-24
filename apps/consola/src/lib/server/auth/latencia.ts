// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Que una respuesta tarde siempre lo mismo (al menos `minimoMs`), pase lo que pase
 * por dentro. Pedir el código de recuperación hace más trabajo si el usuario existe
 * (busca, anula el anterior, escribe el nuevo) que si no, y esa diferencia de unos
 * milisegundos es una forma de saber qué usuarios hay aunque el texto sea idéntico.
 * El suelo (muy por encima de lo que tarda lo más lento) la tapa.
 */
export async function conPiso<T>(minimoMs: number, tarea: () => Promise<T>): Promise<T> {
	const desde = Date.now();
	try {
		return await tarea();
	} finally {
		const falta = minimoMs - (Date.now() - desde);
		if (falta > 0) await new Promise((r) => setTimeout(r, falta));
	}
}

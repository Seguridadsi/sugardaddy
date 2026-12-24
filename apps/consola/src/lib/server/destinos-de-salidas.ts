// SPDX-License-Identifier: AGPL-3.0-only
/*
 * A dónde salen las salidas de avisos y los conectores de respuesta es de Cloud. En
 * esta edición no hay ni unas ni otros: la salida restringida del cortafuegos estricto
 * y la lista compartida no tienen nada que añadir de ellos.
 */
export async function destinosDeSalidas(
	_normalizar: (destino: string) => string | null,
	_que?: 'tcp' | 'directas' | 'udp'
): Promise<string[]> {
	return [];
}

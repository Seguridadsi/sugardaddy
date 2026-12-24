// SPDX-License-Identifier: AGPL-3.0-only
/*
 * «Mismo operador» (idea 5 de honey-artex, docs/diseno/honey-artex.md): una trampa con
 * la primera instalación abierta deja a cada IP quedarse con la consola eligiendo la
 * contraseña del administrador. Esa contraseña no se adivina: es la suya, y la repite
 * en sus máquinas. Si la misma sale elegida desde dos IP o más, es el mismo operador.
 * Reutiliza la agrupación por huella de Captured passwords (credenciales.ts), la misma
 * que junta las contraseñas de Cowrie.
 */
export const mismoOperador = (f: { tomaIps?: number | null }) => (f.tomaIps ?? 0) >= 2;

/* Lo que se lee en la fila: cuántas IP la eligieron al quedarse con una consola. */
export function textoToma(f: { tomaIps?: number | null }): string | null {
	const n = f.tomaIps ?? 0;
	if (n <= 0) return null;
	return n === 1
		? 'Chosen by 1 IP when taking over an unclaimed console'
		: `Same operator: chosen by ${n} IPs when taking over an unclaimed console`;
}

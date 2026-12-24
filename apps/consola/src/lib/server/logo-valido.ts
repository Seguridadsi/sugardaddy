// SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';

/* Tope del logotipo que manda la central: un logo pesa decenas de KB, no megas. */
export const MAX_LOGO_BYTES = 1024 * 1024;
const TIPOS = ['image/png', 'image/jpeg', 'image/webp'];

/*
 * ¿Vale lo que la central dice que es el logotipo? Tipos y tamaño acotados, y el
 * sha256 de la imagen igual al firmado. La huella ya impide que la cambie quien no
 * tiene la clave; el tope impide que un logo (firmado o no) llene la base o la
 * memoria de la consola al decodificarlo.
 */
export function logoValido(
	l: unknown,
	huellaFirmada: string
): { tipo: string; datos: string } | null {
	if (!l || typeof l !== 'object') return null;
	const { tipo, datos } = l as { tipo?: unknown; datos?: unknown };
	if (typeof tipo !== 'string' || typeof datos !== 'string') return null;
	if (!TIPOS.includes(tipo)) return null;
	/* Antes de decodificar: el base64 mide 4/3 de la imagen. */
	if (datos.length > Math.ceil((MAX_LOGO_BYTES * 4) / 3) + 4) return null;
	const b = Buffer.from(datos, 'base64');
	if (b.length === 0 || b.length > MAX_LOGO_BYTES) return null;
	if (createHash('sha256').update(b).digest('hex') !== huellaFirmada) return null;
	return { tipo, datos };
}

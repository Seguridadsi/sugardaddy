// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Fin del periodo de soporte de una versión (CRA art. 13.8 y 13.19;
 * docs/seguridad/politica-soporte.md §3): el mes de su publicación más 60 meses.
 * Solo la fecha que pide la ley; el texto que la acompaña es seco a propósito.
 */

/* Meses de soporte desde el mes de publicación. */
export const MESES_DE_SOPORTE = 60;

export type MesAnio = { anio: number; mes: number };

/*
 * El mes de publicación. Una cadena ISO («2026-11-30T17:20:13+01:00», «2026-11») se lee
 * tal cual, con el mes de quien publicó (el del manifiesto firmado); una Date, en UTC.
 * null si no es una fecha válida.
 */
export function mesDePublicacion(publicada: string | Date): MesAnio | null {
	if (publicada instanceof Date) {
		if (Number.isNaN(publicada.getTime())) return null;
		return { anio: publicada.getUTCFullYear(), mes: publicada.getUTCMonth() + 1 };
	}
	const m = /^(\d{4})-(\d{2})(?:$|-\d{2}(?:$|T))/.exec(publicada.trim());
	if (!m) return null;
	const anio = Number(m[1]);
	const mes = Number(m[2]);
	if (mes < 1 || mes > 12) return null;
	return { anio, mes };
}

/* El mes y año en que acaba el soporte de una versión publicada en esa fecha, o null. */
export function finDeSoporte(publicada: string | Date): MesAnio | null {
	const p = mesDePublicacion(publicada);
	if (!p) return null;
	const total = p.anio * 12 + (p.mes - 1) + MESES_DE_SOPORTE;
	return { anio: Math.floor(total / 12), mes: (total % 12) + 1 };
}

/* «MM/AAAA», como se enseña en la consola y en el panel. */
export function textoMesAnio(f: MesAnio): string {
	return `${String(f.mes).padStart(2, '0')}/${f.anio}`;
}

/* «MM/AAAA» del fin de soporte, o null si la fecha de publicación no vale. */
export function finDeSoporteTexto(publicada: string | Date): string | null {
	const f = finDeSoporte(publicada);
	return f ? textoMesAnio(f) : null;
}

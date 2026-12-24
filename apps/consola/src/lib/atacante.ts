// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El atacante que se guarda con cada evento (eventos.atacante_clase y
 * eventos.atacante): la clase y el nombre de quienEs, sin el motivo. Se calcula
 * una vez, al recibir, para poder contar (los agentes de IA de la consola) y
 * filtrar la lista de eventos sin volver a leer cada línea.
 *
 * Pura y sin fallos: si quienEs se rompe con un detalle raro, sale null y el
 * evento se guarda igual. La línea firmada no se toca: es una pista sacada del
 * detalle, que escribió el atacante.
 */
import { quienEs, type ClaseQuien } from './quien-es';

export type Atacante = { clase: ClaseQuien; nombre: string };

/* El nombre puede ser lo que un cliente MCP dice de sí mismo: se acota. */
export const MAXIMO_NOMBRE_ATACANTE = 120;

const CLASES: readonly ClaseQuien[] = [
	'ia',
	'ataque',
	'barrido',
	'programa',
	'persona',
	'navegador'
];

export function atacanteDe(detalle: Record<string, unknown> | null | undefined): Atacante | null {
	try {
		const q = quienEs(detalle);
		if (!q) return null;
		/* Sin NUL (Postgres no lo admite en text) ni saltos: se ve en una línea. */
		const nombre = q.nombre
			.replace(/[\u0000-\u001f\u007f]+/g, ' ')
			.trim()
			.slice(0, MAXIMO_NOMBRE_ATACANTE);
		return nombre ? { clase: q.clase, nombre } : null;
	} catch {
		return null;
	}
}

/* Lo que hay en la base, si es de las clases conocidas; si no, como si no hubiera nada. */
export function atacanteGuardado(
	clase: string | null | undefined,
	nombre: string | null | undefined
): Atacante | null {
	return clase && nombre && (CLASES as readonly string[]).includes(clase)
		? { clase: clase as ClaseQuien, nombre }
		: null;
}

/* Las dos columnas de eventos, para el insert al recibir (sensor.ts, balizas-rele.ts). */
export function columnasAtacante(detalle: Record<string, unknown> | null | undefined): {
	atacanteClase: string | null;
	atacante: string | null;
} {
	const a = atacanteDe(detalle);
	return { atacanteClase: a?.clase ?? null, atacante: a?.nombre ?? null };
}

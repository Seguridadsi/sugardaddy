// SPDX-License-Identifier: AGPL-3.0-only
/* Lo puro de exo-nodo.ts, sin base de datos: para sus pruebas. */

/* Lo que sigue en marcha tras una prueba sin guardar. */
export const VIDA_PEDIDO_MS = 30 * 60_000;

/* Pura: con lo leído de la base, si el nodo tiene que tener el contenedor. */
export function hayQueTenerExo(
	conectorGuardado: boolean,
	pedido: string | null,
	ahora = Date.now()
): boolean {
	if (conectorGuardado) return true;
	const t = pedido ? Date.parse(pedido) : NaN;
	return Number.isFinite(t) && ahora - t >= -60_000 && ahora - t < VIDA_PEDIDO_MS;
}

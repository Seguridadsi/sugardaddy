// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los sensores que siguen en pie. Uno retirado ni corre ni se conecta: la lista de Sensors lo
 * enseña aparte («Removed», con su historia), pero la pestaña Health no lo cuenta, o saldría
 * como «caído» para siempre.
 */
export function sensoresActivos<T extends { retirado?: unknown }>(lista: readonly T[]): T[] {
	return lista.filter((x) => !x.retirado);
}

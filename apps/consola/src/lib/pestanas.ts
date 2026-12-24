// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las pestañas de una página: los datos por un lado y la configuración por otro,
 * nunca mezclados en vertical. La pestaña va en la dirección (?tab=), así
 * funciona sin JavaScript, aguanta una recarga y se puede enlazar. La primera
 * es la de serie y no lleva parámetro.
 */
export type Pestana = { id: string; texto: string };

/* Lo que se lee de la dirección: vale una URL y el page.url de solo lectura de Kit 3. */
type Direccion = {
	readonly pathname: string;
	readonly search: string;
	readonly searchParams: { get(nombre: string): string | null };
};

export function pestanaDe<const T extends readonly Pestana[]>(
	url: Direccion,
	pestanas: T
): T[number]['id'] {
	const pedida = url.searchParams.get('tab');
	return pestanas.some((p) => p.id === pedida) ? (pedida as T[number]['id']) : pestanas[0].id;
}

/* El enlace a una pestaña, conservando el resto de la dirección. */
export function enlacePestana(url: Direccion, pestanas: readonly Pestana[], id: string): string {
	const p = new URLSearchParams(url.search);
	if (id === pestanas[0].id) p.delete('tab');
	else p.set('tab', id);
	const q = p.toString();
	return q ? `${url.pathname}?${q}` : url.pathname;
}

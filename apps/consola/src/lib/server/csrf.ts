// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Peticiones que cambian algo y que el navegador dice que vienen de otro sitio
 * (Sec-Fetch-Site), aunque no lleven Content-Type de formulario: la comprobación
 * de SvelteKit solo mira Origin en formularios. Una trampa HTTPS en la misma IP
 * que la consola es «same-site» para el navegador (los puertos no separan
 * sitios ni cookies): lo que una página suya mande a la consola se corta aquí
 * (auditoría 2026-11-26, ZC-8). Sin la cabecera (sensores, actualizador, curl,
 * navegadores antiguos) no se decide nada: sigue lo de SvelteKit.
 */
const CAMBIAN = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function csrfRechaza(request: Request): boolean {
	const sitio = request.headers.get('sec-fetch-site');
	return CAMBIAN.has(request.method) && (sitio === 'same-site' || sitio === 'cross-site');
}

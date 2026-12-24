// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las rutas que se ven sin sesión (hooks.server.ts). Aparte, para poder
 * probarlas sin levantar la consola.
 */

/*
 * Lo único que se ve sin sesión: la entrada (normal y de emergencia) y las
 * API de los sensores, el actualizador y los firewalls, que se autentican
 * cada una con su token.
 */
export const PUBLICO = [
	'/sign-in',
	'/auth/',
	'/emergency',
	'/api/sensor/',
	/* Lo pide curl desde la máquina de un sensor remoto; lo protege el código de un solo uso. */
	'/instalar-sensor/',
	'/api/actualizador/',
	'/api/salud',
	'/api/edl/',
	/* La raíz (pública) de la CA del nodo: hace falta antes de entrar sin avisos. */
	'/ca-raiz.crt'
];

/*
 * Estas casan solo con la ruta exacta o con algo DENTRO de ella («/api/v1/…»),
 * no por prefijo a secas: «/api/v10» o «/api/mcp-x» no quedan abiertas por
 * parecerse. La API pública y el MCP de control: cada petición lleva su token
 * de API (lib/server/api).
 */
export const PUBLICO_CARPETA = ['/api/v1', '/api/mcp'];

/*
 * Las de PUBLICO que acaban en «/» abren lo que hay dentro; las demás, la ruta
 * exacta y lo que cuelga de ella, nunca otra que solo empiece igual
 * («/api/salud-interna», «/emergencyx»; auditoría 2026-11-24, AUTH-05).
 */
export const esPublica = (ruta: string) =>
	PUBLICO.some((p) =>
		p.endsWith('/') ? ruta.startsWith(p) : ruta === p || ruta.startsWith(p + '/')
	) || PUBLICO_CARPETA.some((p) => ruta === p || ruta.startsWith(p + '/'));

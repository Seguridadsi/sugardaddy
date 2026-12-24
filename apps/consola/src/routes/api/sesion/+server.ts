// SPDX-License-Identifier: AGPL-3.0-only
/*
 * ¿Sigue abierta la sesión? Lo pregunta la página cada minuto (sesion-caducada.ts).
 * hooks.server.ts no la cuenta como actividad y, sin sesión, contesta 401 en vez
 * de mandar a la entrada.
 */
export const GET = () =>
	new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } });

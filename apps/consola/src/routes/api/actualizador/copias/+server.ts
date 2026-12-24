// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { guardarInforme, paraElActualizador } from '#lib/server/copias-fuera.ts';
import { extremo, vieneDeCaddy } from '#lib/server/proxy-caddy.ts';

/*
 * Las copias del nodo, fuera de la máquina (docs/diseno/copias-fuera.md): el
 * actualizador pregunta adónde subirlas (con la credencial descifrada: solo por
 * esta puerta local y con su token) y cuenta lo que ha hecho.
 */
export const GET = async ({ request, platform }) => {
	/*
	 * La credencial solo sale por la red interna (consola:3000), nunca por Caddy:
	 * ni con el token se da desde fuera. Se mira la conexión, no solo la cabecera
	 * X-Forwarded-For, que se puede quitar o poner (auditoría del 2026-11-24).
	 */
	const par = extremo(platform);
	if (request.headers.has('x-forwarded-for') || (par && (await vieneDeCaddy(par))))
		error(404, 'Not found');
	exigirActualizador(request);
	return json(await paraElActualizador(), { headers: { 'cache-control': 'no-store' } });
};

export const POST = async ({ request }) => {
	exigirActualizador(request);
	const b = await leerJson(request);
	if (!b || typeof b !== 'object' || Array.isArray(b)) error(400, 'Expected a JSON object');
	await guardarInforme(b as Record<string, unknown>);
	return json({ ok: true });
};

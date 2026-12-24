// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La puerta local del actualizador: el proceso aparte que tiene el socket de
 * Docker y cambia las imágenes. La consola nunca toca Docker; solo le dice qué
 * versión firmada toca y apunta cómo ha ido.
 */
import { timingSafeEqual } from 'node:crypto';
import { error } from '@sveltejs/kit';
import { env } from '#lib/server/entorno.ts';

export function exigirActualizador(request: Request) {
	const esperado = env.ACTUALIZADOR_TOKEN;
	if (!esperado || esperado.length < 32) error(503, 'The updater is not configured on this node');
	const dado = request.headers.get('authorization')?.replace(/^Bearer /, '') ?? '';
	const a = Buffer.from(dado);
	const b = Buffer.from(esperado);
	if (a.length !== b.length || !timingSafeEqual(a, b)) error(401, 'Invalid updater token');
}

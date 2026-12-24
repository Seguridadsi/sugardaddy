// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El kit de recuperación de las copias (V32): la pública con la que el nodo firma sus
 * copias, en la línea que lee restaurar.sh. No es secreto, pero solo lo descarga quien
 * administra los ajustes, y queda en la auditoría.
 */
import { error } from '@sveltejs/kit';
import { env } from '#lib/server/entorno.ts';
import { exigir } from '#lib/server/auth/permisos.ts';
import { kitParaDescargar } from '#lib/server/copias-fuera.ts';

export const GET = async ({ locals }) => {
	const u = exigir(locals, 'ajustes');
	const kit = await kitParaDescargar(u.correo, env.NODO_NOMBRE || env.NODO_ID || '');
	if (!kit) error(404, 'The node has not reported its backup signing key yet.');
	return new Response(kit, {
		headers: {
			'content-type': 'text/plain; charset=utf-8',
			'content-disposition': 'attachment; filename="sugardaddy-recovery-kit.txt"',
			'cache-control': 'no-store'
		}
	});
};

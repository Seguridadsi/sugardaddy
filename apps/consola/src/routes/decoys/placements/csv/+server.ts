// SPDX-License-Identifier: AGPL-3.0-only
import { error } from '@sveltejs/kit';
import { auditar } from '#lib/server/consultas.ts';
import { inventario } from '#lib/server/colocaciones.ts';
import {
	MAX_HISTORIA_COLOCACIONES,
	construirCsvColocaciones
} from '#lib/server/exportar-colocaciones.ts';

/*
 * Descarga del inventario de colocaciones (D7) en CSV: lo mismo que la pestaña Placements de
 * Honeypots (las abiertas y la historia). Como la de eventos, lo puede hacer cualquier usuario
 * con sesión (ver la pestaña no pide un permiso aparte) y queda en la auditoría con quién y
 * cuántas, nunca el contenido.
 */
export const GET = async ({ locals }) => {
	const u = locals.usuario;
	if (!u) error(401, 'Sign in first.');
	const filas = await inventario({ historia: MAX_HISTORIA_COLOCACIONES });
	await auditar(u.correo, 'placements exported to CSV', { colocaciones: filas.length });
	const fecha = new Date().toISOString().slice(0, 10);
	return new Response(construirCsvColocaciones(filas), {
		headers: {
			'content-type': 'text/csv; charset=utf-8',
			'content-disposition': `attachment; filename="sugardaddy-placements-${fecha}.csv"`,
			'cache-control': 'no-store'
		}
	});
};

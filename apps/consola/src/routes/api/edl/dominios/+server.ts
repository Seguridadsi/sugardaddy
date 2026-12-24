// SPDX-License-Identifier: AGPL-3.0-only
import { text } from '@sveltejs/kit';
import { respuestaTextoEdl } from '#lib/server/edl-respuesta.ts';
import { rechazoEdl } from '#lib/server/edl-acceso.ts';
import { edlServido } from '#lib/server/edl-definida.ts';

/*
 * Lista dinámica externa (EDL) de DOMINIOS para filtros de DNS, proxies web y
 * NGFW: un dominio por línea. La misma credencial que la de IPs. Espejo de
 * /api/edl/negra.
 */
export const GET = async ({ request }) => {
	const no = rechazoEdl(request);
	if (no) return no;
	const { cuerpo, headers } = await respuestaTextoEdl('dominios', () => edlServido('dominios'));
	return text(cuerpo, { headers });
};

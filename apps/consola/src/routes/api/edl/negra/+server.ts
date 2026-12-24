// SPDX-License-Identifier: AGPL-3.0-only
import { text } from '@sveltejs/kit';
import { respuestaTextoEdl } from '#lib/server/edl-respuesta.ts';
import { rechazoEdl } from '#lib/server/edl-acceso.ts';
import { edlServido } from '#lib/server/edl-definida.ts';

/*
 * Lista dinámica externa (EDL) para los firewalls: una IP o red por línea,
 * como la piden Palo Alto o Fortinet. El firewall la lee con su credencial
 * (edl-acceso.ts).
 */
export const GET = async ({ request }) => {
	const no = rechazoEdl(request);
	if (no) return no;
	const { cuerpo, headers } = await respuestaTextoEdl('ip', () => edlServido('ip'));
	return text(cuerpo, { headers });
};

// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { recibirEstricto } from '#lib/server/anfitrion.ts';

/* Cómo ha quedado el cortafuegos estricto de la máquina (lib/server/anfitrion.ts). */
export const POST = async ({ request }) => {
	exigirActualizador(request);
	if (!(await recibirEstricto(await leerJson(request))))
		error(400, 'Expected { estado, detalle, huella }');
	return json({ ok: true });
};

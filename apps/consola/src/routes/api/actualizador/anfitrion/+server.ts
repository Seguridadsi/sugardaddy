// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { leerHechos, paraElActualizador, recibirHechos } from '#lib/server/anfitrion.ts';

/*
 * La máquina del nodo (lib/server/anfitrion.ts, docs/diseno/cortafuegos-anfitrion.md).
 * GET: qué tiene que dejar el cortafuegos estricto. POST: lo que el actualizador ve de
 * la máquina (SSH, auditd, Docker).
 */
export const GET = async ({ request }) => {
	exigirActualizador(request);
	return json(await paraElActualizador());
};

export const POST = async ({ request }) => {
	exigirActualizador(request);
	const h = leerHechos(await leerJson(request));
	if (!h) error(400, 'Expected { docker: { version, fijada, desfasada }, maquina? }');
	return json({ ok: true, cambios: await recibirHechos(h) });
};

// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { informeDelNodo, paraElActualizador } from '#lib/server/ca-nodo.ts';

/*
 * La CA propia del nodo (docs/diseno/ca-nodo.md): el actualizador pregunta si
 * el administrador ha confirmado la raíz preparada y cuenta en qué CA está el
 * HTTPS de la consola y cómo fue el cambio.
 */
export const GET = async ({ request }) => {
	exigirActualizador(request);
	return json(await paraElActualizador());
};

export const POST = async ({ request }) => {
	exigirActualizador(request);
	const b = await leerJson(request);
	if (!(await informeDelNodo(b)))
		error(400, 'Expected { modo, raiz, huella, direccion, resultado }');
	return json({ ok: true });
};

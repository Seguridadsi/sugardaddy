// SPDX-License-Identifier: AGPL-3.0-only
import { json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { exoNecesario } from '#lib/server/exo-nodo.ts';

/*
 * El actualizador pregunta si el nodo tiene que tener el contenedor sugardaddy-exo
 * (lib/server/exo-nodo.ts): lo arranca o lo quita según la respuesta.
 */
export const GET = async ({ request }) => {
	exigirActualizador(request);
	return json(await exoNecesario());
};

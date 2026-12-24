// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { comprobarVersiones } from '#lib/server/actualizaciones.ts';
import { bajaParaActualizador, pasadoACommunity } from '#lib/server/canal.ts';

/*
 * La baja en el panel y el paso a Community (D3-A, docs/administrador/clientes/baja.md). GET:
 * las claves del panel y quién es este nodo (el actualizador las fija la primera vez) y, solo si
 * ya toca, el aviso de baja firmado, que él comprueba con las suyas. POST: el actualizador ha
 * cambiado el nodo a Community; el canal queda como histórico.
 */
export const GET = async ({ request }) => {
	exigirActualizador(request);
	return json(await bajaParaActualizador());
};

export const POST = async ({ request }) => {
	exigirActualizador(request);
	const b = await leerJson(request);
	if (!b || typeof b !== 'object') error(400, 'Expected { nodo, cliente, clavesCommunity, aviso }');
	if (!(await pasadoACommunity(b))) error(409, 'There is no offboarding notice for this node');
	/* La versión de Community, ya, sin esperar al reloj de 6 horas: lo que sale, a Ajustes. */
	comprobarVersiones().catch((e) => console.error('[baja] Community version check', e));
	return json({ ok: true });
};

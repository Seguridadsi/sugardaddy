import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '$lib/server/actualizador';
import { comprobarVersiones } from '$lib/server/actualizaciones';
import { bajaParaActualizador, pasadoACommunity } from '$lib/server/canal';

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
	const b = await request.json().catch(() => null);
	if (!b || typeof b !== 'object') error(400, 'Expected { nodo, cliente, clavesCommunity, aviso }');
	if (!(await pasadoACommunity(b))) error(409, 'There is no offboarding notice for this node');
	/* La versión de Community, ya, sin esperar al reloj de 6 horas: lo que sale, a Ajustes. */
	comprobarVersiones().catch((e) => console.error('[baja] Community version check', e));
	return json({ ok: true });
};

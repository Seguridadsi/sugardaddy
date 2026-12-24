// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { bajaParaSensorRemoto, sensorRemotoPasadoACommunity } from '#lib/server/canal.ts';
import { sensorDe } from '#lib/server/sensor.ts';

/*
 * La baja en el panel y el paso a Community de un sensor remoto, que sigue a su nodo (D3-A,
 * docs/administrador/clientes/baja.md). GET, con el token del sensor: quién es el nodo y las
 * claves del panel (el actualizador del sensor las fija la primera vez) y, solo cuando el nodo ya
 * pasó, el aviso firmado con el que lo hizo, que el actualizador comprueba con las suyas. POST: el
 * actualizador del sensor ha pasado su máquina a Community; queda en la auditoría.
 */
export const GET = async ({ request }) => {
	const sensor = await sensorDe(request);
	if (!sensor.remoto) error(403, 'The local sensor follows the node updater');
	return json(await bajaParaSensorRemoto());
};

export const POST = async ({ request }) => {
	const sensor = await sensorDe(request);
	if (!sensor.remoto) error(403, 'The local sensor follows the node updater');
	const b = await leerJson(request);
	if (!b || typeof b !== 'object') error(400, 'Expected { nodo, cliente, aviso }');
	if (!(await sensorRemotoPasadoACommunity(sensor.id, b)))
		error(409, 'This node has not moved to Community with that offboarding notice');
	return json({ ok: true });
};

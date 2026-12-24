// SPDX-License-Identifier: AGPL-3.0-only
import { error, json } from '@sveltejs/kit';
import { marcaDelPanel } from '#lib/server/canal.ts';
import { sensorDe } from '#lib/server/sensor.ts';

/*
 * La marca de tiempo para el actualizador de un sensor remoto (docs/diseno/firmas-raiz.md §3):
 * la que repartió el panel, tal cual. Él la comprueba con sus claves y prefiere la de la copia
 * estática si llega a ella; con su cabeza mira las versiones en el registro de transparencia.
 * Solo la lee: su estado lo cuenta el nodo.
 */
export const GET = async ({ request }) => {
	const sensor = await sensorDe(request);
	if (!sensor.remoto) error(403, 'The local sensor follows the node updater');
	return json({ marca: await marcaDelPanel() });
};

// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { sensorDe } from '#lib/server/sensor.ts';
import { anotarToque } from '#lib/server/toques.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/* El sensor cuenta cómo ha ido un toque de «Prueba mi detección» (toques.ts). */
export const POST = async ({ request }) => {
	const sensor = await sensorDe(request);
	const d = await leerJson(request);
	if (!d || typeof d.id !== 'string' || !UUID.test(d.id) || typeof d.ok !== 'boolean')
		error(400, 'Malformed touch');
	await anotarToque(sensor.id, d.id, d.ok, typeof d.detalle === 'string' ? d.detalle : null);
	return json({ ok: true });
};

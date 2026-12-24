// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { eq } from 'drizzle-orm';
import { compararVersiones } from '@sugardaddy/canal';
import { auditar } from '#lib/server/consultas.ts';
import { db, schema as s } from '#lib/server/db/index.ts';
import { releaseDelNodo, resultadoConfiguracionRemota, retenido } from '#lib/server/canal.ts';
import { sensorDe } from '#lib/server/sensor.ts';

/*
 * El actualizador de un sensor remoto pregunta aquí, con el token del sensor,
 * si hay una versión más nueva que la suya: la del nodo, firmada tal cual
 * llegó. Él vuelve a verificar la firma con su clave fijada.
 */
export const GET = async ({ request, url }) => {
	const sensor = await sensorDe(request);
	if (!sensor.remoto) error(403, 'The local sensor is updated with the node');
	if (await retenido(sensor.id)) return json(null);
	const actual = url.searchParams.get('actual') ?? '';
	if (!/^\d+\.\d+\.\d+$/.test(actual)) error(400, 'Missing the current version (?actual=x.y.z)');
	const { firmada, release } = await releaseDelNodo();
	return json(
		compararVersiones(release.version, actual) > 0
			? { version: release.version, release: firmada }
			: null
	);
};

export const POST = async ({ request }) => {
	const sensor = await sensorDe(request);
	if (!sensor.remoto) error(403, 'The local sensor is updated with the node');
	const b = await leerJson(request);
	if (typeof b?.version !== 'string' || !['aplicando', 'aplicada', 'fallida'].includes(b?.estado))
		error(400, 'Expected { version, estado, detalle }');
	/* Solo una versión con su forma: la ficha del sensor no muestra lo que se le ocurra (auditoría 2026-11-24). */
	if (!/^\d{1,4}\.\d{1,4}\.\d{1,6}$/.test(b.version)) error(400, 'Expected a version like 1.2.3');
	if (b.tipo === 'configuracion') {
		await resultadoConfiguracionRemota(sensor.id, b.version, b.estado, String(b.detalle ?? ''));
		return json({ ok: true });
	}
	if (b.estado === 'aplicada')
		await db.update(s.sensores).set({ version: b.version }).where(eq(s.sensores.id, sensor.id));
	if (b.estado !== 'aplicando')
		await auditar(`sensor ${sensor.id}`, `update ${b.estado}`, {
			version: b.version,
			detalle: String(b.detalle ?? '').slice(0, 500)
		});
	return json({ ok: true });
};

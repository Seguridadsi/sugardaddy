// SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { db, schema as s } from '#lib/server/db/index.ts';
import { trampasQueRegistranSiempre } from '#lib/server/pruebas.ts';
import { plan, sensorDe, versionAgente } from '#lib/server/sensor.ts';
import { toquesPendientes } from '#lib/server/toques.ts';
import { PROTOCOLO_SENSOR, VERSION_MINIMA_AGENTE } from '#lib/compatibilidad.ts';
import { PREGUNTAR_IP_EN } from '#lib/server/ip-publica-sensor.ts';

/*
 * El sensor lo pide cada pocos segundos: además del plan, cuenta como latido.
 * Con Sugardaddy-Registro: si dice que tiene credencial del registro privado;
 * sin ella (anteriores a la 0.12.1) recibe la imagen pública de una trampa si
 * el módulo la trae y, si no, esa trampa queda en espera con su motivo. Con
 * Sugardaddy-Version dice su versión: las trampas que piden un sensor más
 * nuevo (sensorMinimo) no se le mandan, y se guarda en version_agente (el
 * hecho agente.version de su destino). Las dos se escriben solo si cambian.
 * Con el plan se lleva los toques de prueba que tenga pedidos (toques.ts) y, si
 * no registra lo que viene de su máquina, en qué trampas se registra igual. Una
 * consola anterior no lo dice, y registra todo.
 *
 * Lo que contesta lleva su huella en ETag. Un sensor que ya tiene eso mismo lo
 * dice con If-None-Match y recibe un 304 sin cuerpo: con una web a medida de
 * 100 KB o muchos sensores remotos, el plan no viaja entero cada diez segundos
 * si no ha cambiado. La petición cuenta igual como latido. Un sensor anterior
 * no manda la cabecera y recibe el plan de siempre.
 */
export const GET = async ({ request }) => {
	const sensor = await sensorDe(request);
	const registro = request.headers.get('sugardaddy-registro') === 'si';
	const version = request.headers.get('sugardaddy-version');
	const agente = versionAgente(version);
	const cambios = {
		...(sensor.registroPrivado !== registro ? { registroPrivado: registro } : {}),
		...(sensor.versionAgente !== agente ? { versionAgente: agente } : {})
	};
	if (Object.keys(cambios).length)
		await db.update(s.sensores).set(cambios).where(eq(s.sensores.id, sensor.id));
	const toques = await toquesPendientes(sensor.id);
	const cuerpo = JSON.stringify({
		sensor: sensor.id,
		ultimoHash: sensor.ultimoHash,
		...(await plan(sensor.id, registro, version ?? undefined, sensor.claveHash)),
		...(toques.length ? { toques } : {}),
		/* Dónde pregunta por su IP pública (ip-publica-sensor.ts); un sensor anterior lo ignora. */
		ipPublicaEn: PREGUNTAR_IP_EN,
		...(sensor.registrarPropio
			? {}
			: { ignorarPropio: true, registrarSiempre: await trampasQueRegistranSiempre(sensor.id) })
	});
	/* Aditivo: un agente que no las lee las ignora. */
	const compat = {
		'sugardaddy-protocol': String(PROTOCOLO_SENSOR),
		'sugardaddy-min-version': VERSION_MINIMA_AGENTE
	};
	const etag = `"${createHash('sha256').update(cuerpo).digest('base64url')}"`;
	if (request.headers.get('if-none-match') === etag)
		return new Response(null, { status: 304, headers: { etag, ...compat } });
	return new Response(cuerpo, { headers: { 'content-type': 'application/json', etag, ...compat } });
};

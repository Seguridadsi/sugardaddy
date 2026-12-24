// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { resultadoActualizacion } from '#lib/server/canal.ts';

export const POST = async ({ request }) => {
	exigirActualizador(request);
	const b = await leerJson(request);
	const estado = b?.estado;
	if (typeof b?.version !== 'string' || !['aplicando', 'aplicada', 'fallida'].includes(estado))
		error(400, 'Expected { version, estado, detalle }');
	const tipo = b.tipo === 'configuracion' ? 'configuracion' : 'version';
	const ok = await resultadoActualizacion(b.version, estado, String(b.detalle ?? ''), tipo);
	if (!ok) error(409, 'That version is not the pending one');
	return json({ ok: true });
};

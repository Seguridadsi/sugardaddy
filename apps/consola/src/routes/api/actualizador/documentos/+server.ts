// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { documentosDeLicencia, leerVeredictos, licenciaGuardada } from '#lib/server/candado.ts';
import { db, schema as s } from '#lib/server/db/index.ts';

/*
 * El registro de transparencia de la licencia (docs/diseno/firmas-raiz.md §4, «Documentos»).
 * GET: los textos firmados de la licencia y de su certificado de MSP, para que el actualizador
 * los mire en el registro con la cabeza de la copia pública. POST: qué ha concluido y si, con
 * su política, alguno deja de valer; candado.ts lo aplica.
 */
export const GET = async ({ request }) => {
	exigirActualizador(request);
	return json({ documentos: documentosDeLicencia(await licenciaGuardada()) });
};

export const POST = async ({ request }) => {
	exigirActualizador(request);
	const valor = leerVeredictos(await leerJson(request));
	if (!valor) error(400, 'Expected { documentos: [{ tipo, huella, estado, bloquear }] }');
	await db
		.insert(s.ajustes)
		.values({ clave: 'registro-documentos', valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	return json({ ok: true });
};

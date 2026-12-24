// SPDX-License-Identifier: AGPL-3.0-only
import { leerJson } from '#lib/server/cuerpo-json.ts';
import { error, json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { recibirAuditd } from '#lib/server/anfitrion.ts';

/* Los eventos de auditd de la máquina (claves sd-*), a la auditoría (lib/server/anfitrion.ts). */
export const POST = async ({ request }) => {
	exigirActualizador(request);
	const n = await recibirAuditd(await leerJson(request));
	if (n === null) error(400, 'Expected { eventos: [...], omitidos }');
	return json({ ok: true, apuntados: n });
};

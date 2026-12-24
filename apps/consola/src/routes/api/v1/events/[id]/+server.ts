// SPDX-License-Identifier: AGPL-3.0-only
/* Un evento en el contrato de eventos v1 (D9). */
import { servir } from '#lib/server/api/http.ts';
import { AVISO_NO_CONFIABLE, unEvento } from '#lib/server/api/recursos.ts';

export const GET = (event) =>
	servir(event, async () => {
		const e = await unEvento(event.params.id);
		return e ? { notice: AVISO_NO_CONFIABLE, event: e } : null;
	});

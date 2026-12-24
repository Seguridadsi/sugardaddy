// SPDX-License-Identifier: AGPL-3.0-only
/* Todo lo que el nodo sabe de una IP (lib/server/api/investigar.ts). */
import { servir } from '#lib/server/api/http.ts';
import { buscarIp } from '#lib/server/api/investigar.ts';
import { AVISO_NO_CONFIABLE } from '#lib/server/api/recursos.ts';

export const GET = (event) =>
	servir(event, async () => {
		const x = await buscarIp(event.params.ip);
		return x ? { notice: AVISO_NO_CONFIABLE, ip: x } : null;
	});

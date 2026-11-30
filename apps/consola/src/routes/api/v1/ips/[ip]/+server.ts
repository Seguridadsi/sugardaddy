/* Todo lo que el nodo sabe de una IP (lib/server/api/investigar.ts). */
import { servir } from '$lib/server/api/http';
import { buscarIp } from '$lib/server/api/investigar';
import { AVISO_NO_CONFIABLE } from '$lib/server/api/recursos';

export const GET = (event) =>
	servir(event, async () => {
		const x = await buscarIp(event.params.ip);
		return x ? { notice: AVISO_NO_CONFIABLE, ip: x } : null;
	});

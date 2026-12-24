// SPDX-License-Identifier: AGPL-3.0-only
import { leerReto, resolverReto, type PropositoReto } from '@sugardaddy/canal/reto-correo';

/*
 * La prueba de trabajo que pide el panel antes de mandar un correo por un camino
 * abierto (apps/central, lib/server/reto-correo.ts; hallazgos C50 y V17 de la auditoría
 * de código del 2026-11-27): el registro de Community y el código de recuperación. La
 * consola pide el reto, busca el nonce (unos segundos, a tramos para no parar el
 * servidor) y lo manda con la petición.
 *
 * Un panel anterior no tiene /api/registro/reto (404): se pide sin reto, como antes.
 * Más de MAX_BITS no se intenta: tardaría demasiado, y el panel contestará 428.
 */
const MAX_BITS = 28;

export async function retoDelPanel(
	panel: string,
	para: PropositoReto
): Promise<{ reto?: string; nonce?: string }> {
	try {
		const r = await fetch(`${panel}/api/registro/reto?para=${para}`, {
			signal: AbortSignal.timeout(10_000)
		});
		if (!r.ok) return {};
		const { reto, bits } = (await r.json()) as { reto?: unknown; bits?: unknown };
		const d = leerReto(reto);
		if (!d || d.p !== para || typeof bits !== 'number' || d.b > MAX_BITS) return {};
		return { reto: reto as string, nonce: await resolverReto(reto as string, d.b) };
	} catch {
		return {};
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Ajustes → Diagnostics: el paquete de diagnóstico para soporte
 * (lib/server/diagnostico.ts). Qué lleva, qué no y las descargas anteriores. La
 * descarga es archive/+server.ts.
 */
import { exigir } from '#lib/server/auth/permisos.ts';
import { historialDiagnosticos } from '#lib/server/diagnostico.ts';

export const load = async ({ locals }) => {
	exigir(locals, 'ajustes');
	const historial = await historialDiagnosticos(20);
	return {
		historial: historial.map((h) => ({
			id: h.id,
			cuando: h.cuando.toISOString(),
			quien: h.quien,
			bytes: typeof h.detalle.bytes === 'number' ? h.detalle.bytes : null,
			sha256: typeof h.detalle.sha256 === 'string' ? h.detalle.sha256 : null
		}))
	};
};

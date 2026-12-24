// SPDX-License-Identifier: AGPL-3.0-only
import {
	AVISO,
	AVISO_EMPLEADOS,
	NOTAS,
	cobertura,
	obligaciones
} from '#lib/server/cumplimiento.ts';
import { datosCobertura, periodoDias, PERIODOS } from '#lib/server/cumplimiento-datos.ts';

/*
 * Compliance: a qué medidas de ENS, NIS2, ISO 27001, DORA, D3FEND y Engage
 * ayudan las trampas que están en marcha en este nodo, con las condiciones
 * resueltas con sus datos (SIEM, respuesta automática, sensor External), y las
 * obligaciones que crea la propia trampa. Solo lee: la ve cualquier usuario
 * con sesión, como los informes. En las dos ediciones; el informe para
 * auditores (PDF y CSV) es de Cloud, como los demás informes.
 */
export const load = async ({ url }) => {
	const dias = periodoDias(url.searchParams.get('days'));
	const d = await datosCobertura(dias, new Date(), true);
	return {
		dias,
		periodos: [...PERIODOS],
		desde: d.desde,
		marcos: cobertura(d, d.nombres),
		obligaciones: obligaciones(d),
		trampas: d.trampas.length,
		externas: d.trampas.filter((t) => t.externa).length,
		conRespuesta: d.trampas.filter((t) => t.reglasAutomaticas.length > 0).length,
		respuestas: d.respuestas.map((r) => ({ nombre: r.nombre, reglas: r.reglas })),
		siem: d.siem,
		community: d.community,
		aviso: AVISO,
		avisoEmpleados: AVISO_EMPLEADOS,
		notas: NOTAS as Record<string, string>
	};
};

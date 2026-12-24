// SPDX-License-Identifier: AGPL-3.0-only
import { exigir } from '#lib/server/auth/permisos.ts';
import { FILAS_AUDITORIA, auditoriaPagina } from '#lib/server/gestion.ts';
import { FILAS_GRABACIONES, grabacionesPagina } from '#lib/server/soporte-registro.ts';

/*
 * Dos pestañas: la auditoría entera y lo grabado de las sesiones de soporte de
 * SeguridadSI (soporte-registro.ts), cada petición con quién y qué respondió.
 */
export const load = async ({ locals, url }) => {
	exigir(locals, 'ajustes');
	const enSoporte = url.searchParams.get('tab') === 'support';
	const q = enSoporte ? '' : (url.searchParams.get('q') ?? '');
	const entradas = enSoporte ? null : await auditoriaPagina(q);
	const grabado = enSoporte ? await grabacionesPagina() : null;
	return {
		q,
		filas: entradas?.filas ?? [],
		/* Hay más entradas que las enseñadas: la pantalla lo dice en vez de cortar en silencio. */
		masEntradas: entradas?.hayMas ?? false,
		filasMostradas: FILAS_AUDITORIA,
		soporte: (grabado?.filas ?? []).map((x) => ({ ...x, cuando: x.cuando.toISOString() })),
		masSoporte: grabado?.hayMas ?? false,
		soporteMostradas: FILAS_GRABACIONES
	};
};

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Estadísticas de eventos en una ventana (lib/server/api/investigar.ts).
 * ?since=<ISO>&until=<ISO>&decoy=<id>&include_benign=true|false
 */
import { leerFiltroEstadisticas, servir, sinError } from '#lib/server/api/http.ts';
import { estadisticasEventos } from '#lib/server/api/investigar.ts';

export const GET = (event) =>
	servir(event, async () =>
		sinError(await estadisticasEventos(leerFiltroEstadisticas(event.url.searchParams)))
	);

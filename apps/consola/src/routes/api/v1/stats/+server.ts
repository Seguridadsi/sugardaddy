/*
 * Estadísticas de eventos en una ventana (lib/server/api/investigar.ts).
 * ?since=<ISO>&until=<ISO>&decoy=<id>&include_benign=true|false
 */
import { leerFiltroEstadisticas, servir, sinError } from '$lib/server/api/http';
import { estadisticasEventos } from '$lib/server/api/investigar';

export const GET = (event) =>
	servir(event, async () =>
		sinError(await estadisticasEventos(leerFiltroEstadisticas(event.url.searchParams)))
	);

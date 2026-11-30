/*
 * Los eventos en el contrato de eventos v1 (D9, docs/event-contract-v1.md).
 * ?since=<ISO>&until=<ISO>&min_severity=low|medium|high|critical&decoy=<id>
 * &include_benign=true|false&limit=1..200
 */
import { ID_ESQUEMA_V1, VERSION_CONTRATO_V1 } from '@sugardaddy/contrato/evento-v1';
import { leerFiltroEventos, servir } from '$lib/server/api/http';
import { AVISO_NO_CONFIABLE, listaEventos } from '$lib/server/api/recursos';

export const GET = (event) =>
	servir(event, async () => ({
		notice: AVISO_NO_CONFIABLE,
		schema: ID_ESQUEMA_V1,
		schema_version: VERSION_CONTRATO_V1,
		events: await listaEventos(leerFiltroEventos(event.url.searchParams))
	}));

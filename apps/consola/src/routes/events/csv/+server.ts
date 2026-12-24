// SPDX-License-Identifier: AGPL-3.0-only
import { error } from '@sveltejs/kit';
import {
	ESTADOS_TRIAJE,
	SEVERIDADES,
	auditar,
	eventosPlanosPorLotes,
	nombresTrampas,
	type FiltroEscaner,
	type FiltroTriaje
} from '#lib/server/consultas.ts';
import { filtroQuien } from '#lib/filtro-quien.ts';
import { geo } from '#lib/server/geo.ts';
import { ipsTor } from '#lib/server/tor.ts';
import { flujoCsvEventos } from '#lib/server/csv-eventos.ts';

/*
 * Descarga de los eventos en CSV, con los mismos filtros que la página de
 * Eventos. Pensado para la edición community («saca tus datos tú mismo»), pero
 * útil en cualquier edición. Lo puede hacer cualquier usuario con sesión (ver
 * los eventos no pide un permiso aparte); queda en la auditoría con quién y
 * cuántos, nunca el contenido. El CSV (y su escapado anti-fórmula) se arma en
 * csv-eventos.ts; aquí solo se resuelve la geo local por IP.
 */

export const GET = async ({ url, locals }) => {
	const u = locals.usuario;
	if (!u) error(401, 'Sign in first.');

	const pedida = url.searchParams.get('desde');
	const desde = SEVERIDADES.find((x) => x === pedida) ?? 'baja';
	const trampa = url.searchParams.get('trampa') || undefined;
	const origen = url.searchParams.get('origen')?.trim() || undefined;
	/* Usuario EXACTO (sin trim: se guarda verbatim), como en la página de Eventos. */
	const usuario = url.searchParams.get('usuario') || undefined;
	const atacante = url.searchParams.get('atacante')?.slice(0, 120) || undefined;
	const quien = filtroQuien(url.searchParams.get('quien'));
	const q = url.searchParams.get('q')?.trim() || undefined;
	const pedidoT = url.searchParams.get('triaje');
	const triaje: FiltroTriaje | undefined =
		pedidoT === 'sin' || (ESTADOS_TRIAJE as readonly string[]).includes(pedidoT ?? '')
			? (pedidoT as FiltroTriaje)
			: undefined;

	const nombres = await nombresTrampas();
	const pedidoE = url.searchParams.get('escaner');
	const escaner = pedidoE === 'solo' || pedidoE === 'sin' ? (pedidoE as FiltroEscaner) : undefined;
	const filtro = { desde, trampa, origen, usuario, atacante, quien, q, triaje, escaner };
	const tor = await ipsTor();
	const fecha = new Date().toISOString().slice(0, 10);

	/*
	 * A un flujo: los eventos se leen de mil en mil y se escriben según llegan (la memoria no
	 * crece con el número de eventos); el tope es por bytes y, si se alcanza, la última línea lo
	 * dice. La geo es la que ya se ve en pantalla, de las bases locales (la IP no sale del nodo).
	 * La auditoría se escribe al acabar, con lo que de verdad se entregó.
	 */
	const csv = flujoCsvEventos({
		lotes: eventosPlanosPorLotes(filtro),
		nombres,
		geoDe: (ip) => geo(ip),
		tor,
		alTerminar: (r) =>
			auditar(u.correo, 'events exported to CSV', {
				eventos: r.eventos,
				bytes: r.bytes,
				cortado: r.cortado,
				/* Un lote pasó de 60 s y la base lo cortó: el fichero está incompleto y lo dice. */
				cortadoPorTiempo: r.lento,
				interrumpido: r.interrumpido,
				filtro: {
					desde,
					trampa: trampa ?? null,
					origen: origen ?? null,
					usuario: usuario ?? null,
					atacante: atacante ?? null,
					quien: quien ?? null,
					q: q ?? null,
					triaje: triaje ?? null,
					escaner: escaner ?? null
				}
			}).catch((e) => console.error('[events/csv] audit:', e instanceof Error ? e.message : e))
	});

	return new Response(csv, {
		headers: {
			'content-type': 'text/csv; charset=utf-8',
			'content-disposition': `attachment; filename="sugardaddy-events-${fecha}.csv"`,
			'cache-control': 'no-store'
		}
	});
};

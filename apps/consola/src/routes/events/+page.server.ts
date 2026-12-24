// SPDX-License-Identifier: AGPL-3.0-only
import { fail } from '@sveltejs/kit';
import { exigir } from '#lib/server/auth/permisos.ts';
import { FILTROS_QUIEN, NOMBRE_FILTRO_QUIEN, filtroQuien } from '#lib/filtro-quien.ts';
import { puede } from '#lib/permisos.ts';
import {
	BusquedaLenta,
	ESTADOS_TRIAJE,
	SEVERIDADES,
	agruparEventos,
	etiquetasModulos,
	eventos,
	fijarTriaje,
	geoDe,
	nombresTrampas,
	quitarTriaje,
	totalEventos,
	type EstadoTriaje,
	type FiltroEscaner,
	type FiltroTriaje
} from '#lib/server/consultas.ts';

/* El triaje pedido en la URL: uno de los tres, «sin» (sin triar) o nada (todos). */
const triajeDe = (v: string | null): FiltroTriaje | undefined =>
	v === 'sin' || (ESTADOS_TRIAJE as readonly string[]).includes(v ?? '')
		? (v as FiltroTriaje)
		: undefined;

/* Un UUID de verdad (v4/v8…), no solo 36 caracteres de hex y guiones: así un
 * valor con el formato raro da 400 limpio y no un 500 de Postgres. */
const ES_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const load = async ({ url, locals }) => {
	const pedida = url.searchParams.get('desde');
	const desde = SEVERIDADES.find((x) => x === pedida) ?? 'baja';
	const trampa = url.searchParams.get('trampa') ?? '';
	const origen = url.searchParams.get('origen')?.trim() ?? '';
	/* El usuario EXACTO (p. ej. desde el perfil de un usuario); sin trim, se guarda verbatim. */
	const usuario = url.searchParams.get('usuario') ?? '';
	/* El atacante EXACTO (desde los agentes de IA de Inicio), como se guardó al recibir. */
	const atacante = url.searchParams.get('atacante')?.slice(0, 120) ?? '';
	const quien = filtroQuien(url.searchParams.get('quien'));
	const q = url.searchParams.get('q')?.trim() ?? '';
	const triaje = triajeDe(url.searchParams.get('triaje'));
	/* Las visitas de un escáner conocido se ven; aquí se dejan solas o se quitan. */
	const pedidoEscaner = url.searchParams.get('escaner');
	const escaner =
		pedidoEscaner === 'solo' || pedidoEscaner === 'sin'
			? (pedidoEscaner as FiltroEscaner)
			: undefined;
	/* Agrupar eventos repetidos (misma IP, trampa y acción) en una fila con cuenta. */
	const agrupar = url.searchParams.get('agrupar') === '1';
	const nombres = await nombresTrampas();
	let busquedaLenta = false;
	const lista = await eventos({
		desde,
		trampa: trampa || undefined,
		origen: origen || undefined,
		usuario: usuario || undefined,
		atacante: atacante || undefined,
		quien,
		q: q || undefined,
		triaje,
		escaner
	}).catch((e) => {
		if (!(e instanceof BusquedaLenta)) throw e;
		busquedaLenta = true;
		return [];
	});
	const vistos = agrupar ? agruparEventos(lista) : lista;

	return {
		ahora: Date.now(),
		eventos: vistos,
		agrupado: agrupar,
		/* La búsqueda libre pasó del tope de tiempo y se cortó. */
		busquedaLenta,
		/* Eventos traídos (antes de agrupar): el agrupado y el ×N son solo de estos. */
		cargados: lista.length,
		geos: await geoDe(lista),
		total: await totalEventos(),
		filtro: {
			desde,
			trampa,
			origen,
			usuario,
			atacante,
			quien: quien ?? '',
			q,
			triaje: triaje ?? '',
			escaner: escaner ?? '',
			agrupar
		},
		estadosTriaje: ESTADOS_TRIAJE,
		quienes: FILTROS_QUIEN.map((id) => ({ id, nombre: NOMBRE_FILTRO_QUIEN[id] })),
		/* Solo quien puede triar (operador/admin) ve el control; a un lector no se
		 * le enseña un botón que luego daría 403. Con eventos agrupados no se triaja
		 * por evento (se marcaría el representante, no el grupo). */
		puedeTriar: !agrupar && !!locals.usuario && puede(locals.usuario.roles, 'desplegar'),
		/* El enlace a las reglas de triaje automático (su gestión es de operador). */
		puedeReglas: !!locals.usuario && puede(locals.usuario.roles, 'desplegar'),
		trampas: Object.entries(nombres).map(([id, nombre]) => ({ id, nombre })),
		nombres,
		modulos: etiquetasModulos()
	};
};

export const actions = {
	/* Marcar un evento (revisado / falso positivo / interesante) con una nota. */
	triaje: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const f = await request.formData();
		const evento = String(f.get('evento') ?? '');
		const estado = String(f.get('estado') ?? '');
		const nota = String(f.get('nota') ?? '');
		if (!ES_UUID.test(evento)) return fail(400, { error: 'Invalid event.' });
		if (!(ESTADOS_TRIAJE as readonly string[]).includes(estado))
			return fail(400, { error: 'Invalid triage status.' });
		const ok = await fijarTriaje(u.correo, evento, estado as EstadoTriaje, nota || null);
		if (!ok) return fail(404, { error: 'That event no longer exists.' });
		return { mensaje: 'Triage saved.' };
	},
	/* Quitar el triaje de un evento (vuelve a «sin triar»). */
	quitarTriaje: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const evento = String((await request.formData()).get('evento') ?? '');
		if (!ES_UUID.test(evento)) return fail(400, { error: 'Invalid event.' });
		await quitarTriaje(u.correo, evento);
		return { mensaje: 'Triage removed.' };
	}
};

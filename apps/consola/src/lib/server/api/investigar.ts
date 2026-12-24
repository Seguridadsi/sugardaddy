// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lectura para investigar y contar (API v1 y MCP de control): estadísticas de
 * eventos, el informe mensual, todo lo que se sabe de una IP, la ficha de una
 * trampa, los destinos y el catálogo. Solo lectura, alcance «read», con las
 * mismas reglas que recursos.ts: lo que escribió el atacante va en «untrusted»
 * y las contraseñas que probó no salen nunca.
 *
 * Las consultas son las de la consola (informe.ts, origenes.ts, catalogo.ts,
 * geo.ts, tor.ts); aquí solo se cuentan y se traducen a un JSON estable en
 * inglés.
 */
import { and, desc, eq, gte, isNotNull, isNull, lt, ne, or, sql } from 'drizzle-orm';
import { contenidaEn } from '@sugardaddy/canal';
import { tipoEvento, type Accion, type Severidad, type TipoTrampa } from '@sugardaddy/contrato';
import { TIPO_EVENTO_V1 } from '@sugardaddy/contrato/evento-v1';
import { db, schema as s } from '../db';
import { geo } from '../geo';
import { ipsTor } from '../tor';
import { normalizarIp } from '../buscar-ip';
import { catalogoConSuscripcion, porQueNo } from '../catalogo';
import { puertosCon } from './guiado';
import {
	MOTIVO_INCIDENTE,
	SEVERIDAD,
	TIPO_TRAMPA,
	iso,
	listaColocaciones,
	listaTrampas,
	textoNoConfiable
} from './recursos';

const SEVERIDADES: Severidad[] = ['baja', 'media', 'alta', 'critica'];

/* ---------- estadísticas ---------- */

export const DIAS_ESTADISTICAS = { defecto: 30, max: 365 } as const;
const TOPE_FILAS = 10;

export type FiltroEstadisticas = {
	since?: Date;
	until?: Date;
	decoy?: string;
	/* Como en /events: con true, también pruebas, escáneres y orígenes conocidos. */
	includeBenign?: boolean;
};

/* La ventana: por defecto los últimos 30 días; como mucho 365. */
export function ventanaEstadisticas(f: FiltroEstadisticas, ahora = new Date()) {
	const hasta = f.until ?? ahora;
	const desde = f.since ?? new Date(hasta.getTime() - DIAS_ESTADISTICAS.defecto * 86_400_000);
	if (desde >= hasta) return { error: 'since must be before until.' } as const;
	if (hasta.getTime() - desde.getTime() > DIAS_ESTADISTICAS.max * 86_400_000)
		return { error: `The window can be at most ${DIAS_ESTADISTICAS.max} days.` } as const;
	return { desde, hasta } as const;
}

/*
 * Cuántos eventos, de qué, contra qué y desde dónde, en una ventana. La técnica
 * ATT&CK sale por evento como en el contrato v1 (queHacerAhora): se cuenta por
 * módulo, clase, acción y severidad y se reparte aquí.
 */
export async function estadisticasEventos(f: FiltroEstadisticas, ahora = new Date()) {
	const v = ventanaEstadisticas(f, ahora);
	if ('error' in v) return v;
	const { desde, hasta } = v;
	const donde = and(
		gte(s.eventos.cuando, desde),
		lt(s.eventos.cuando, hasta),
		f.decoy ? eq(s.eventos.trampa, f.decoy) : undefined,
		f.includeBenign ? undefined : eq(s.eventos.prueba, false),
		f.includeBenign ? undefined : isNull(s.eventos.escaner),
		f.includeBenign ? undefined : or(isNull(s.eventos.apartado), ne(s.eventos.apartado, 'conocido'))
	);
	const n = sql<number>`count(*)::int`;
	const [[totales], porSeveridad, porDia, porAccion, porTrampa, porOrigen, porTecnica, [alertas]] =
		await Promise.all([
			db
				.select({
					eventos: n,
					origenes: sql<number>`count(distinct ${s.eventos.ip})::int`,
					trampas: sql<number>`count(distinct ${s.eventos.trampa})::int`
				})
				.from(s.eventos)
				.where(donde),
			db
				.select({ severidad: s.eventos.severidad, n })
				.from(s.eventos)
				.where(donde)
				.groupBy(s.eventos.severidad),
			db
				.select({
					dia: sql<string>`to_char(date_trunc('day', ${s.eventos.cuando} at time zone 'UTC'), 'YYYY-MM-DD')`,
					n
				})
				.from(s.eventos)
				.where(donde)
				.groupBy(sql`1`)
				.orderBy(sql`1`),
			db
				.select({ accion: s.eventos.accion, n })
				.from(s.eventos)
				.where(donde)
				.groupBy(s.eventos.accion),
			db
				.select({ trampa: s.eventos.trampa, nombre: s.trampas.nombre, modulo: s.eventos.modulo, n })
				.from(s.eventos)
				.leftJoin(s.trampas, eq(s.trampas.id, s.eventos.trampa))
				.where(donde)
				.groupBy(s.eventos.trampa, s.trampas.nombre, s.eventos.modulo)
				.orderBy(desc(n))
				.limit(TOPE_FILAS),
			db
				.select({ ip: s.eventos.ip, n, ultimo: sql<Date>`max(${s.eventos.cuando})` })
				.from(s.eventos)
				.where(and(donde, isNotNull(s.eventos.ip)))
				.groupBy(s.eventos.ip)
				.orderBy(desc(n))
				.limit(TOPE_FILAS),
			db
				.select({
					modulo: s.eventos.modulo,
					tipo: s.eventos.tipo,
					accion: s.eventos.accion,
					severidad: s.eventos.severidad,
					n
				})
				.from(s.eventos)
				.where(donde)
				.groupBy(s.eventos.modulo, s.eventos.tipo, s.eventos.accion, s.eventos.severidad),
			db
				.select({ n })
				.from(s.incidentesAbiertos)
				.where(
					and(
						gte(s.incidentesAbiertos.abierto, desde),
						lt(s.incidentesAbiertos.abierto, hasta),
						f.decoy
							? sql`${s.incidentesAbiertos.trampas} @> ${JSON.stringify([f.decoy])}::jsonb`
							: undefined
					)
				)
		]);

	const tecnicas = new Map<string, { id: string; name: string; url: string; events: number }>();
	void porTecnica;
	const tor = porOrigen.length ? await ipsTor() : new Set<string>();
	const cuenta = new Map(porSeveridad.map((x) => [x.severidad, x.n]));
	return {
		window: { since: desde.toISOString(), until: hasta.toISOString() },
		filters: { decoy: f.decoy ?? null, include_benign: !!f.includeBenign },
		totals: {
			events: totales.eventos,
			distinct_sources: totales.origenes,
			decoys_touched: totales.trampas,
			alerts_opened: alertas.n
		},
		by_severity: Object.fromEntries(SEVERIDADES.map((x) => [SEVERIDAD[x], cuenta.get(x) ?? 0])),
		by_day: porDia.map((x) => ({ day: x.dia, events: x.n })),
		by_event_type: Object.fromEntries(
			porAccion
				.map((x) => [TIPO_EVENTO_V1[x.accion as Accion] ?? 'other', x.n] as const)
				.sort((a, b) => b[1] - a[1])
		),
		by_attack_technique: [...tecnicas.values()].sort((a, b) => b.events - a.events),
		top_decoys: porTrampa.map((x) => ({
			id: x.trampa,
			name: x.nombre ?? x.trampa,
			module: x.modulo,
			events: x.n
		})),
		top_sources: porOrigen.map((x) => {
			const g = geo(x.ip);
			return {
				ip: x.ip,
				events: x.n,
				last_seen: iso(x.ultimo),
				country: g?.pais ?? null,
				asn: g?.asn ?? null,
				organization: g?.organizacion ?? null,
				tor: tor.has(x.ip as string)
			};
		})
	};
}

/* ---------- una IP ---------- */

const TOPE_ALERTAS_IP = 20;
const TOPE_USUARIOS_IP = 10;

/*
 * Todo lo que el nodo sabe de una IP: dónde está y quién la opera, si es Tor,
 * si es un origen conocido, si está en la lista negra o blanca, qué ha tocado
 * y sus alertas. Los usuarios que probó van en «untrusted»; las contraseñas,
 * nunca. null si no es una IP.
 */
export async function buscarIp(entrada: string, ahora = new Date()) {
	const ip = normalizarIp(entrada);
	if (!ip) return null;
	const deIp = and(eq(s.eventos.ip, ip), eq(s.eventos.prueba, false));
	const n = sql<number>`count(*)::int`;
	const [[ev], porSeveridad, trampas, usuarios, alertas, listas, origenes, tor] = await Promise.all(
		[
			db
				.select({
					n,
					primero: sql<Date | null>`min(${s.eventos.cuando})`,
					ultimo: sql<Date | null>`max(${s.eventos.cuando})`
				})
				.from(s.eventos)
				.where(deIp),
			db
				.select({ severidad: s.eventos.severidad, n })
				.from(s.eventos)
				.where(deIp)
				.groupBy(s.eventos.severidad),
			db
				.select({
					trampa: s.eventos.trampa,
					nombre: s.trampas.nombre,
					modulo: s.eventos.modulo,
					n,
					ultimo: sql<Date>`max(${s.eventos.cuando})`
				})
				.from(s.eventos)
				.leftJoin(s.trampas, eq(s.trampas.id, s.eventos.trampa))
				.where(deIp)
				.groupBy(s.eventos.trampa, s.trampas.nombre, s.eventos.modulo)
				.orderBy(desc(n)),
			db
				.select({ usuario: s.eventos.usuario, n })
				.from(s.eventos)
				.where(and(deIp, isNotNull(s.eventos.usuario)))
				.groupBy(s.eventos.usuario)
				.orderBy(desc(n))
				.limit(TOPE_USUARIOS_IP),
			db
				.select()
				.from(s.incidentesAbiertos)
				.where(eq(s.incidentesAbiertos.origen, ip))
				.orderBy(desc(s.incidentesAbiertos.actividad))
				.limit(TOPE_ALERTAS_IP),
			db
				.select()
				.from(s.listas)
				.where(or(eq(s.listas.clase, 'ip'), eq(s.listas.clase, 'red'))),
			Promise.resolve(null),
			ipsTor()
		]
	);
	const g = geo(ip);
	void origenes;
	const enListas = listas.filter(
		(l) =>
			(!l.caduca || l.caduca > ahora) &&
			(l.clase === 'ip' ? normalizarIp(l.valor) === ip : contenidaEn(ip, [l.valor]))
	);
	const cuenta = new Map(porSeveridad.map((x) => [x.severidad, x.n]));
	return {
		ip,
		country: g?.pais ?? null,
		asn: g?.asn ?? null,
		organization: g?.organizacion ?? null,
		tor: tor.has(ip),
		known_source: null,
		lists: enListas.map((l) => ({
			list: l.lista === 'negra' ? 'block' : 'allow',
			scope: l.ambito,
			value: l.valor,
			reason: l.motivo,
			expires_at: iso(l.caduca)
		})),
		events: {
			total: ev.n,
			first_seen: iso(ev.primero),
			last_seen: iso(ev.ultimo),
			by_severity: Object.fromEntries(SEVERIDADES.map((x) => [SEVERIDAD[x], cuenta.get(x) ?? 0]))
		},
		decoys_touched: trampas.map((t) => ({
			id: t.trampa,
			name: t.nombre ?? t.trampa,
			module: t.modulo,
			events: t.n,
			last_seen: iso(t.ultimo)
		})),
		alerts: alertas.map((a) => ({
			id: a.id,
			status: a.estado === 'abierto' ? 'open' : 'closed',
			severity: SEVERIDAD[a.severidad],
			reason: MOTIVO_INCIDENTE[a.motivo] ?? a.motivo,
			events: a.eventos,
			first_event_at: iso(a.primero),
			last_event_at: iso(a.ultimo)
		})),
		untrusted: {
			usernames_tried: usuarios.map((u) => ({
				username: textoNoConfiable(u.usuario),
				events: u.n
			}))
		}
	};
}

/* ---------- una trampa ---------- */

/*
 * La ficha de una trampa: estado, dónde está, por qué vía, puertos y actividad.
 * Sin sus parámetros: llevan las credenciales cebo, y quien tiene un token no
 * tiene por qué saber cuáles son (se ven en la consola).
 */
export async function unaTrampa(id: string, ahora = new Date()) {
	if (!/^[a-z0-9][a-z0-9._-]{0,199}$/i.test(id)) return null;
	const base = (await listaTrampas()).find((t) => t.id === id);
	if (!base) return null;
	const [[fila], [act], colocaciones, catalogo] = await Promise.all([
		db
			.select({
				via: s.trampas.via,
				ejecutor: s.trampas.ejecutor,
				escucha: s.trampas.escucha,
				parametros: s.trampas.parametros,
				caduca: s.trampas.caduca
			})
			.from(s.trampas)
			.where(eq(s.trampas.id, id)),
		db
			.select({
				n30: sql<number>`count(*) filter (where ${s.eventos.cuando} >= ${new Date(ahora.getTime() - 30 * 86_400_000).toISOString()}::timestamptz)::int`,
				ultimo: sql<Date | null>`max(${s.eventos.cuando})`
			})
			.from(s.eventos)
			.where(and(eq(s.eventos.trampa, id), eq(s.eventos.prueba, false))),
		listaColocaciones({ decoy: id, state: 'open' }),
		catalogoConSuscripcion()
	]);
	const m = catalogo.find((h) => h.id === base.module);
	const puertos =
		m && fila.ejecutor === 'contenedor@1' ? puertosCon(m, fila.via, fila.parametros ?? {}) : [];
	return {
		...base,
		module_name: m?.nombre ?? null,
		method: fila.via,
		executor: fila.ejecutor,
		listen_address: fila.escucha,
		ports: puertos,
		expires_at: iso(fila.caduca),
		activity: { events_last_30_days: act.n30, last_event_at: iso(act.ultimo) },
		open_placements: colocaciones.length
	};
}

/* ---------- destinos ---------- */

/* Dónde se pueden poner trampas: las máquinas de los sensores y los sistemas sin sensor (nube, fileserver…). */
export async function listaDestinos() {
	const [filas, cuenta] = await Promise.all([
		db
			.select({
				id: s.destinos.id,
				nombre: s.destinos.nombre,
				tipo: s.destinos.tipo,
				sensor: s.destinos.sensor,
				sensorNombre: s.sensores.nombre,
				activo: s.destinos.activo,
				conexion: s.destinos.conexion,
				creado: s.destinos.creado
			})
			.from(s.destinos)
			.leftJoin(s.sensores, eq(s.sensores.id, s.destinos.sensor))
			.orderBy(s.destinos.creado),
		db
			.select({
				destino: sql<
					string | null
				>`coalesce("trampas"."destino", (select d.id from ${s.destinos} d where d.sensor = "trampas"."sensor"))`,
				n: sql<number>`count(*)::int`
			})
			.from(s.trampas)
			.groupBy(sql`1`)
	]);
	const porDestino = new Map(cuenta.map((c) => [c.destino, c.n]));
	return filas.map((d) => ({
		id: d.id,
		name: d.nombre,
		type: d.tipo,
		sensor: d.sensor ? { id: d.sensor, name: d.sensorNombre } : null,
		enabled: d.activo,
		cloud_connected: !!d.conexion,
		decoys: porDestino.get(d.id) ?? 0,
		created_at: iso(d.creado)
	}));
}

/* ---------- catálogo ---------- */

export type FiltroCatalogo = { type?: keyof typeof TIPO_TRAMPA; availableOnly?: boolean };

/*
 * El catálogo entero con su ficha: qué es, qué detecta, dónde ponerla, qué
 * necesita y cómo se instala, y si este nodo puede desplegarla (y si no, por
 * qué). Todo lo escribe SeguridadSI en los manifiestos.
 */
export async function listaCatalogo(f: FiltroCatalogo = {}) {
	return (await catalogoConSuscripcion())
		.filter((m) => !f.type || tipoEvento(m) === f.type)
		.filter((m) => !f.availableOnly || m.disponible)
		.map((m) => {
			const automatica = m.vias.some((v) => v.ejecutor !== 'manual@1');
			return {
				id: m.id,
				name: m.nombre,
				description: m.descripcion,
				type: TIPO_TRAMPA[tipoEvento(m)],
				version: m.versionModulo,
				detects: m.ficha?.detecta ?? null,
				where: m.ficha?.donde ?? null,
				requirements: m.ficha?.requisitos ?? [],
				installation: {
					automatic: m.ficha?.instalacion?.automatica ?? automatica,
					manual: m.vias.some((v) => v.ejecutor === 'manual@1')
				},
				methods: m.vias.map((v) => ({ id: v.id, name: v.nombre ?? v.id, executor: v.ejecutor })),
				based_on: m.procedencia ? m.procedencia.proyecto : null,
				available: m.disponible,
				unavailable_reason: m.disponible ? null : porQueNo(m)
			};
		});
}

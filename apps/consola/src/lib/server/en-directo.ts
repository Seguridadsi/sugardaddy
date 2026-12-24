// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La vista Live (/live): lo que está entrando ahora. Un listado que crece solo (por SSE,
 * /live/stream), las cifras de la última hora y el mapa de orígenes con un arco hacia el
 * país de cada sensor. El listado avanza por la hora de llegada (recibido), no por la del
 * ataque: un evento puede llegar con una hora de ataque anterior a la de los ya vistos.
 *
 * Entra todo lo que ve la lista de eventos salvo el canario (ruido de cada pocas horas):
 * las pruebas y los escáneres salen con su etiqueta, como allí.
 */
import { and, asc, desc, eq, gt, gte, sql } from 'drizzle-orm';
import { db, schema as s } from './db';
import { geo } from './geo';
import { ipPublicaSensor } from './ip-publica-sensor';

/* El listado: lo último al cargar. */
export const FILAS_EN_DIRECTO = 50;
/* Las cifras y el mapa: la última hora. */
export const VENTANA_EN_DIRECTO = 60 * 60 * 1000;
/*
 * «recibido» es la hora en que EMPEZÓ la transacción que guardó el evento: una que empezó
 * antes puede terminar después de que ya hayamos leído más allá. Por eso cada vuelta relee
 * estos segundos hacia atrás y se queda con los que no había mandado ya.
 */
export const MARGEN_EN_DIRECTO = 15_000;
const POR_VUELTA = 500;

export type EventoEnDirecto = {
	id: string;
	recibido: string;
	cuando: string;
	trampa: string;
	modulo: string;
	tipo: string;
	accion: string;
	severidad: string;
	ip: string | null;
	red: string | null;
	pais: string | null;
	organizacion: string | null;
	sensor: string | null;
	/* El país del sensor (por su IP pública), para resaltar el arco del evento en el mapa. */
	paisSensor: string | null;
	escaner: string | null;
	prueba: boolean;
};

/* La red del origen: /24 en IPv4 y /48 en IPv6, lo que suele compartir un mismo atacante. */
export function redDe(ip: string | null): string | null {
	if (!ip) return null;
	const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(ip);
	if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
	if (!ip.includes(':')) return null;
	const [cabeza] = ip.split('::');
	const grupos = cabeza.split(':').filter(Boolean);
	while (grupos.length < 3) grupos.push('0');
	return `${grupos.slice(0, 3).join(':')}::/48`;
}

/* Desde dónde seguir (la URL o Last-Event-ID): una fecha en milisegundos, o nada. */
export function desdeDe(v: string | null): number | null {
	if (!v || !/^\d{1,15}$/.test(v)) return null;
	const n = Number(v);
	return n > 0 ? n : null;
}

const e = s.eventos;
const consulta = () =>
	db
		.select({
			id: e.id,
			recibido: e.recibido,
			cuando: e.cuando,
			trampa: e.trampa,
			nombreTrampa: s.trampas.nombre,
			modulo: e.modulo,
			tipo: e.tipo,
			accion: e.accion,
			severidad: e.severidad,
			ip: e.ip,
			sensor: s.sensores.nombre,
			sensorId: e.sensor,
			escaner: e.escaner,
			prueba: e.prueba
		})
		.from(e)
		.leftJoin(s.trampas, eq(s.trampas.id, e.trampa))
		.leftJoin(s.sensores, eq(s.sensores.id, e.sensor));

function aEvento(
	f: Awaited<ReturnType<typeof consulta>>[number],
	paises: Map<string, string>
): EventoEnDirecto {
	const g = f.ip ? geo(f.ip) : null;
	return {
		id: f.id,
		recibido: f.recibido.toISOString(),
		cuando: f.cuando.toISOString(),
		trampa: f.nombreTrampa ?? f.trampa,
		modulo: f.modulo,
		tipo: f.tipo,
		accion: f.accion,
		severidad: f.severidad,
		ip: f.ip,
		red: redDe(f.ip),
		pais: g?.pais ?? null,
		organizacion: g?.organizacion ?? null,
		sensor: f.sensor,
		paisSensor: paises.get(f.sensorId) ?? null,
		escaner: f.escaner,
		prueba: f.prueba
	};
}

/* Los últimos que han entrado, del más nuevo al más viejo. */
export async function ultimosEventos(limite = FILAS_EN_DIRECTO): Promise<EventoEnDirecto[]> {
	const [filas, paises] = await Promise.all([
		consulta().where(eq(e.canario, false)).orderBy(desc(e.recibido), desc(e.id)).limit(limite),
		paisesDeSensoresGuardado()
	]);
	return filas.map((f) => aEvento(f, paises));
}

/*
 * Lo que va entrando a partir de `desde` (ms), en orden de llegada y sin repetir: cada
 * llamada a `siguientes` da solo lo nuevo. `hasta` es la hora de llegada más reciente
 * vista, para reanudar (puede repetir algún evento del margen: el navegador los descarta).
 */
export function seguidor(desde: number) {
	let hasta = desde;
	const vistos = new Map<string, number>();
	return {
		get hasta() {
			return hasta;
		},
		async siguientes(): Promise<EventoEnDirecto[]> {
			const filas = await consulta()
				.where(and(eq(e.canario, false), gt(e.recibido, new Date(hasta - MARGEN_EN_DIRECTO))))
				.orderBy(asc(e.recibido), asc(e.id))
				.limit(POR_VUELTA);
			const nuevas = filas.filter((f) => !vistos.has(f.id));
			for (const f of nuevas) {
				const t = f.recibido.getTime();
				vistos.set(f.id, t);
				if (t > hasta) hasta = t;
			}
			for (const [id, t] of vistos) if (t <= hasta - MARGEN_EN_DIRECTO) vistos.delete(id);
			const paises = nuevas.length ? await paisesDeSensoresGuardado() : new Map();
			return nuevas.map((f) => aEvento(f, paises));
		}
	};
}

const direccionesDe = (v: unknown): string[] =>
	Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];

/*
 * El país de cada sensor, por su IP pública (ip-publica-sensor.ts): la que él mismo
 * preguntó al panel, una de su máquina o desde la que llega. Así un sensor de una red
 * interna sale en el país por donde la empresa sale a internet; sin ninguna, sin arco.
 */
async function paisesDeSensores(): Promise<Map<string, string>> {
	const filas = await db
		.select({
			id: s.sensores.id,
			direccion: s.sensores.direccion,
			capacidades: s.sensores.capacidades
		})
		.from(s.sensores);
	const paises = new Map<string, string>();
	for (const f of filas) {
		const h = (f.capacidades as { hechos?: Record<string, { valor?: unknown }> } | null)?.hechos;
		const ip = ipPublicaSensor(
			direccionesDe(h?.['red.direcciones']?.valor),
			f.direccion,
			h?.['red.ipPublica']?.valor
		);
		const pais = ip ? geo(ip)?.pais : null;
		if (pais) paises.set(f.id, pais);
	}
	return paises;
}

/* Los sensores cambian poco: un minuto de memoria para no leerlos en cada vuelta del canal. */
let paisesGuardados: { hasta: number; valor: Promise<Map<string, string>> } | null = null;
function paisesDeSensoresGuardado(): Promise<Map<string, string>> {
	const ahora = Date.now();
	if (!paisesGuardados || paisesGuardados.hasta < ahora) {
		const valor = paisesDeSensores();
		paisesGuardados = { hasta: ahora + 60_000, valor };
		valor.catch(() => (paisesGuardados = null));
	}
	return paisesGuardados.valor;
}

export type ResumenEnDirecto = {
	eventos: number;
	ips: number;
	paises: number;
	trampas: number;
	criticos: number;
	origenes: { pais: string; eventos: number; ips: number }[];
	sensores: { paisSensor: string; eventos: number; ips: number }[];
	flujos: {
		origen: string;
		sensor: string;
		eventos: number;
		ips: number;
		severidad: Severidad;
	}[];
	/* Las barras de la última hora: por trampa y por tipo de evento (por país: origenes). */
	porTrampa: { nombre: string; eventos: number }[];
	porTipo: { nombre: string; eventos: number }[];
};

export type Severidad = 'baja' | 'media' | 'alta' | 'critica';
const SEVERIDADES: Severidad[] = ['baja', 'media', 'alta', 'critica'];
/* En SQL, la gravedad como número (1 a 4) para quedarse con la mayor de un grupo. */
const rangoSev = sql<number>`max(case ${s.eventos.severidad} when 'critica' then 4 when 'alta' then 3 when 'media' then 2 else 1 end)::int`;
const BARRAS = 8;

/*
 * La última hora, agrupada en SQL por IP y sensor (pocas filas) y llevada a países aquí,
 * con la misma base de DB-IP que el resto de la consola. Ni el canario ni las pruebas ni
 * los escáneres: son las cifras de los ataques.
 */
export async function resumenEnDirecto(ahora = Date.now()): Promise<ResumenEnDirecto> {
	const e = s.eventos;
	const ataques = and(
		gte(e.cuando, new Date(ahora - VENTANA_EN_DIRECTO)),
		eq(e.canario, false),
		eq(e.prueba, false),
		sql`${e.escaner} is null`
	);
	const [filas, paisSensor, porTrampa, porTipo] = await Promise.all([
		db
			.select({
				ip: e.ip,
				sensor: e.sensor,
				n: sql<number>`count(*)::int`,
				trampas: sql<string[]>`array_agg(distinct ${e.trampa})`,
				criticos: sql<number>`count(*) filter (where ${e.severidad} = 'critica')::int`,
				sev: rangoSev
			})
			.from(e)
			.where(ataques)
			.groupBy(e.ip, e.sensor),
		paisesDeSensoresGuardado(),
		db
			.select({
				nombre: sql<string>`coalesce(${s.trampas.nombre}, ${e.trampa})`,
				eventos: sql<number>`count(*)::int`
			})
			.from(e)
			.leftJoin(s.trampas, eq(s.trampas.id, e.trampa))
			.where(ataques)
			.groupBy(sql`1`)
			.orderBy(desc(sql`2`))
			.limit(BARRAS),
		db
			/* El tipo de evento es la acción (conexión, autenticación…): el de trampa casi siempre es «contenedor». */
			.select({ nombre: e.accion, eventos: sql<number>`count(*)::int` })
			.from(e)
			.where(ataques)
			.groupBy(e.accion)
			.orderBy(desc(sql`2`))
			.limit(BARRAS)
	]);

	const ips = new Set<string>();
	const trampas = new Set<string>();
	const origenes = new Map<string, { pais: string; eventos: number; ips: Set<string> }>();
	const sensores = new Map<string, { paisSensor: string; eventos: number; ips: Set<string> }>();
	const flujos = new Map<
		string,
		{ origen: string; sensor: string; eventos: number; ips: Set<string>; sev: number }
	>();
	let eventos = 0;
	let criticos = 0;
	for (const f of filas) {
		eventos += f.n;
		criticos += f.criticos;
		for (const t of f.trampas ?? []) trampas.add(t);
		if (f.ip) ips.add(f.ip);
		const origen = f.ip ? geo(f.ip)?.pais : null;
		const destino = f.sensor ? paisSensor.get(f.sensor) : null;
		if (origen && f.ip) {
			const o = origenes.get(origen) ?? { pais: origen, eventos: 0, ips: new Set() };
			o.eventos += f.n;
			o.ips.add(f.ip);
			origenes.set(origen, o);
		}
		if (destino) {
			const d = sensores.get(destino) ?? { paisSensor: destino, eventos: 0, ips: new Set() };
			d.eventos += f.n;
			if (f.ip) d.ips.add(f.ip);
			sensores.set(destino, d);
		}
		if (origen && destino && f.ip) {
			const k = `${origen}>${destino}`;
			const x = flujos.get(k) ?? { origen, sensor: destino, eventos: 0, ips: new Set(), sev: 1 };
			x.eventos += f.n;
			x.sev = Math.max(x.sev, f.sev);
			x.ips.add(f.ip);
			flujos.set(k, x);
		}
	}
	const lista = <T extends { eventos: number; ips: Set<string> }>(m: Map<string, T>) =>
		[...m.values()].sort((a, b) => b.eventos - a.eventos).map((x) => ({ ...x, ips: x.ips.size }));
	return {
		eventos,
		ips: ips.size,
		paises: origenes.size,
		trampas: trampas.size,
		criticos,
		origenes: lista(origenes),
		sensores: lista(sensores),
		/* Los 40 más gruesos: con más, los arcos ya no se leen. */
		flujos: lista(flujos)
			.slice(0, 40)
			.map(({ sev, ...x }) => ({ ...x, severidad: SEVERIDADES[sev - 1] ?? 'baja' })),
		porTrampa,
		porTipo
	};
}

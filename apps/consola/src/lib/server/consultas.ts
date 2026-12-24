// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Todo lo que las páginas leen y escriben. Cada escritura que es una decisión
 * de una persona deja su línea en auditoría, en la misma transacción.
 */
import { lineaJson } from './linea-json';
import {
	and,
	asc,
	desc,
	eq,
	gt,
	gte,
	ilike,
	inArray,
	isNotNull,
	isNull,
	notInArray,
	like,
	or,
	sql
} from 'drizzle-orm';
import { EJECUTORES } from '@sugardaddy/contrato';
import type { Evento, PasosGenerados, Severidad, TipoTrampa } from '@sugardaddy/contrato';
import { env } from '#lib/server/entorno.ts';
import { avisosSensor } from '#lib/capacidades.ts';
import { entornoDe, type Entorno } from '#lib/entorno.ts';
import { RASTREADORES_IA } from '#lib/agente-compartido.ts';
import type { FiltroQuien } from '#lib/filtro-quien.ts';
import { redYVlan } from '#lib/red.ts';
import { ipBuscada, type IpBuscada } from './buscar-ip';
import { db, schema as s } from './db';
import { CREDENCIAL_CADUCADA } from './credenciales-protegidas';
import { honeycosas, traductorDeTrampa } from './catalogo';
import { estadosVisibles, recibe, type EstadoVisible } from './colocacion';
import type { Tx } from './destinos';
import { geo, type Geo } from './geo';
import { descifrar } from './secretos';
import { ipsTor } from './tor';
import { panelesDe, type PanelAtaque } from './paneles-ataque';
import { conConexion } from './conexion-evento';
import { calculoEnFondo } from './calculo-en-fondo';
import { informeDe, type Informe } from './agentes-ataque/listas';
import type { CriterioTriaje } from './triaje-auto';

export const SEVERIDADES = ['baja', 'media', 'alta', 'critica'] as const;
const DIA = 86_400_000;
/* Un sensor que no late en este tiempo se da por caído. */
const LATIDO_MAXIMO = 5 * 60_000;

/* La línea guardada es el evento: se validó contra el contrato al recibirla. */
/* Las líneas guardadas antes de la 0.8.0 llaman "senuelo" a la trampa. */
function evento(linea: string): Evento {
	const { senuelo, ...e } = JSON.parse(linea);
	return senuelo ? { ...e, trampa: senuelo } : e;
}

/*
 * Lo que enseña la consola: el evento firmado más lo que la consola le ha
 * añadido al recibirlo (si es alerta y por qué, y entonces su severidad sube;
 * si lo provocó «Probar»).
 */
/* Los estados de triaje que un operador le pone a un evento (aparte de «sin triar»). */
export const ESTADOS_TRIAJE = ['revisado', 'falso-positivo', 'interesante'] as const;
export type EstadoTriaje = (typeof ESTADOS_TRIAJE)[number];
export type Triaje = { estado: EstadoTriaje; nota: string | null };

export type EventoConsola = Evento & {
	alerta?: string | null;
	prueba?: boolean;
	/* Lo pidió un escáner conocido: el id de su proveedor ($lib/escaner.ts). */
	escaner?: string | null;
	triaje?: Triaje | null;
	/* Trae credenciales cifradas (en la línea van enmascaradas): se pueden revelar con permiso. */
	credencial?: boolean;
};
const conAlerta = (f: {
	linea: string;
	severidad: string;
	alerta: string | null;
	prueba: boolean;
	escaner?: string | null;
	credencial?: boolean;
	triajeEstado?: EstadoTriaje | null;
	triajeNota?: string | null;
}): EventoConsola => ({
	...evento(f.linea),
	severidad: f.severidad as Severidad,
	alerta: f.alerta,
	prueba: f.prueba,
	escaner: f.escaner ?? null,
	credencial: f.credencial ?? false,
	triaje: f.triajeEstado ? { estado: f.triajeEstado, nota: f.triajeNota ?? null } : null
});
/*
 * Solo columnas de `eventos`: lo comparten resumen(), visita() y la lista. El
 * triaje (de otra tabla) NO va aquí; lo añade solo eventos(), que es quien hace
 * el leftJoin. Si se metiera aquí, resumen()/visita() —que no unen triaje—
 * fallarían al construir la consulta (regresión que cazó la revisión).
 */
const COLUMNAS = {
	linea: s.eventos.linea,
	severidad: s.eventos.severidad,
	alerta: s.eventos.alerta,
	prueba: s.eventos.prueba,
	escaner: s.eventos.escaner,
	/* Solo si trae credenciales que revelar: el sobre no sale de la base. */
	credencial: sql<boolean>`(${s.eventos.credencial} is not null and ${s.eventos.credencial} not in ('', ${CREDENCIAL_CADUCADA}))`
};
/* Las columnas de triaje, solo para las consultas que unen la tabla `triaje`. */
const COLUMNAS_TRIAJE = { triajeEstado: s.triaje.estado, triajeNota: s.triaje.nota };

const vivo = (ultimo: Date | null, ahora = Date.now()) =>
	!!ultimo && ahora - ultimo.getTime() < LATIDO_MAXIMO;

async function ajuste<T>(clave: string, porDefecto: T): Promise<T> {
	const [fila] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, clave));
	return (fila?.valor as T) ?? porDefecto;
}

export async function auditar(
	quien: string,
	accion: string,
	detalle: Record<string, unknown> = {}
) {
	await db.insert(s.auditoria).values({ quien, accion, detalle });
}

export async function cabecera() {
	const [{ n }] = await db
		.select({ n: sql<number>`count(*)::int` })
		.from(s.aprobaciones)
		.where(eq(s.aprobaciones.estado, 'pendiente'));
	const nodo = await ajuste('nodo', { nombre: 'Unnamed node', nodo: 'nodo', version: '0.0.0' });
	return {
		/* En una imagen, la versión es la de la imagen: es lo que de verdad está corriendo. */
		cliente: { ...nodo, version: env.SUGARDADDY_VERSION ?? nodo.version },
		pendientes: n
	};
}

export async function nombresTrampas(): Promise<Record<string, string>> {
	const filas = await db.select({ id: s.trampas.id, nombre: s.trampas.nombre }).from(s.trampas);
	return Object.fromEntries(filas.map((f) => [f.id, f.nombre]));
}

/*
 * El estado de triaje por el que se filtra: uno de los tres, «sin» (sin triar
 * todavía) o nada (todos). Lo valida la página; aquí se usa tal cual.
 */
export type FiltroTriaje = EstadoTriaje | 'sin';

/* Las visitas de un escáner conocido: se ven por defecto, con su etiqueta. */
export type FiltroEscaner = 'solo' | 'sin';
const condicionEscaner = (f?: FiltroEscaner) =>
	f === 'solo' ? isNotNull(s.eventos.escaner) : f === 'sin' ? isNull(s.eventos.escaner) : undefined;

/* Escapa los comodines de un LIKE/ILIKE para que el texto se busque literal. */
const sinComodines = (t: string) => t.replace(/[%_\\]/g, '\\$&');

/*
 * El buscador libre de Events. Una IP o un prefijo CIDR busca por el ORIGEN del
 * evento (buscar-ip.ts), con su índice; cualquier otro texto, dentro de la línea
 * firmada (JSON): comando, usuario, URL, crudo. Las credenciales no: en la línea
 * van enmascaradas (una contraseña se busca por su huella en Captured passwords).
 */
function condicionBusqueda(q: string | undefined) {
	if (!q) return undefined;
	const ip = ipBuscada(q);
	return ip ? condicionIp(ip) : ilike(s.eventos.linea, `%${sinComodines(q)}%`);
}

/*
 * Los eventos que vienen de una IP o de una red. Desde la 0.33 la consola guarda
 * el origen ya normalizado (normalizarIp al recibir), pero los de antes están como
 * los mandó el honeypot: una IPv4 de un servidor de doble pila llega como
 * «::ffff:1.2.3.4» y una IPv6, sin abreviar o en mayúsculas. Por eso la IPv4 busca
 * también su forma mapeada y la IPv6 se compara por valor, no por escritura.
 */
function condicionIp(ip: IpBuscada) {
	if (ip.clase === 'ip')
		return ip.ip.includes(':')
			? sql`${s.eventos.ip} like '%:%' and ${dentroDe(ip.ip)}`
			: inArray(s.eventos.ip, [ip.ip, `::ffff:${ip.ip}`]);
	const v4 = ip.comun
		? or(like(s.eventos.ip, `${ip.comun}%`), like(s.eventos.ip, `::ffff:${ip.comun}%`))
		: undefined;
	const red = or(dentroDe(ip.cidr), mapeadaDentroDe(ip.cidr));
	return v4 ? and(v4, red) : red;
}

/*
 * El campo «Source IP»: una IP entera o una red, como en el buscador; cualquier
 * otra cosa («10.30.»), por cómo empieza, también en su forma mapeada.
 */
function condicionOrigen(origen: string | undefined) {
	if (!origen) return undefined;
	const ip = ipBuscada(origen);
	if (ip) return condicionIp(ip);
	const p = origen.replace(/[%_\\]/g, '');
	return or(like(s.eventos.ip, `${p}%`), like(s.eventos.ip, `::ffff:${p}%`));
}
/*
 * `ip` es texto y puede traer algo que no sea una dirección: el CASE garantiza
 * que solo se convierte lo que Postgres sabe leer, y lo demás no casa.
 */
const dentroDe = (red: string) =>
	sql`case when pg_input_is_valid(${s.eventos.ip}, 'inet') then ${s.eventos.ip}::inet <<= ${red}::inet else false end`;
/* Una IPv4 guardada como «::ffff:a.b.c.d» (eventos de antes de la 0.33) dentro de una red IPv4. */
const mapeadaDentroDe = (red: string) =>
	red.includes(':')
		? undefined
		: sql`case when ${s.eventos.ip} like '::ffff:%' and pg_input_is_valid(substr(${s.eventos.ip}, 8), 'inet') then substr(${s.eventos.ip}, 8)::inet <<= ${red}::inet else false end`;

/* Quién ataca (filtro-quien.ts), por la clase guardada al recibir. */
export function condicionQuien(quien: FiltroQuien | undefined) {
	if (!quien) return undefined;
	const rastreadores = [...RASTREADORES_IA];
	if (quien === 'rastreador')
		return and(eq(s.eventos.atacanteClase, 'ia'), inArray(s.eventos.atacante, rastreadores));
	if (quien === 'ia')
		return and(eq(s.eventos.atacanteClase, 'ia'), notInArray(s.eventos.atacante, rastreadores));
	return eq(s.eventos.atacanteClase, quien);
}

export async function eventos(
	filtro: {
		desde?: Severidad;
		trampa?: string;
		origen?: string;
		/* El usuario EXACTO (lo que probó el atacante), no la búsqueda libre. */
		usuario?: string;
		/* Búsqueda libre dentro del evento (comando, usuario, URL, texto crudo…). */
		q?: string;
		triaje?: FiltroTriaje;
		escaner?: FiltroEscaner;
		/* El nombre EXACTO del atacante guardado al recibir (ARTEX, sqlmap…). */
		atacante?: string;
		quien?: FiltroQuien;
	} = {},
	limite = 200
) {
	const desde = SEVERIDADES.indexOf(filtro.desde ?? 'baja');
	const q = filtro.q?.trim();
	/* El texto libre recorre la línea de TODOS los eventos (sin índice): con
	 * millones de filas puede retener una conexión del grupo. Va con tope de tiempo.
	 * Igual el filtro por quién ataca, menos «ia», que es el único con índice. */
	const libre = (!!q && !ipBuscada(q)) || (!!filtro.quien && filtro.quien !== 'ia');
	const filas = await conTope(libre ? TOPE_BUSQUEDA_MS : 0, (cx) =>
		cx
			.select({ ...COLUMNAS, ...COLUMNAS_TRIAJE })
			.from(s.eventos)
			.leftJoin(s.triaje, eq(s.triaje.evento, s.eventos.id))
			.where(
				and(
					inArray(s.eventos.severidad, SEVERIDADES.slice(desde)),
					filtro.trampa ? eq(s.eventos.trampa, filtro.trampa) : undefined,
					/* Lo del canario (canario.ts) es ruido en la lista; en la de una trampa, se ve. */
					filtro.trampa ? undefined : eq(s.eventos.canario, false),
					condicionOrigen(filtro.origen),
					filtro.usuario ? eq(s.eventos.usuario, filtro.usuario) : undefined,
					filtro.atacante ? eq(s.eventos.atacante, filtro.atacante) : undefined,
					condicionQuien(filtro.quien),
					condicionBusqueda(q),
					condicionEscaner(filtro.escaner),
					/* Una visita de un escáner no está por revisar: no es trabajo para nadie. */
					filtro.triaje === 'sin'
						? and(isNull(s.triaje.evento), isNull(s.eventos.escaner))
						: filtro.triaje
							? eq(s.triaje.estado, filtro.triaje)
							: undefined
				)
			)
			.orderBy(desc(s.eventos.cuando))
			.limit(limite)
	);
	return filas.map((f) => conAlerta(f));
}

/* Tope de la búsqueda libre de Events. */
export const TOPE_BUSQUEDA_MS = 15_000;

/* La búsqueda tardó más que el tope y Postgres la cortó. */
export class BusquedaLenta extends Error {
	constructor() {
		super('search timed out');
		this.name = 'BusquedaLenta';
	}
}

const esCancelada = (e: unknown): boolean => {
	const x = e as { code?: string; cause?: { code?: string } } | null;
	return x?.code === '57014' || x?.cause?.code === '57014';
};

/*
 * Ejecuta una consulta con `statement_timeout` local a la transacción (no
 * contamina la conexión del grupo). Con 0 ms, sin tope. Si Postgres la corta
 * (57014), lanza BusquedaLenta.
 */
export async function conTope<T>(ms: number, fn: (cx: Tx) => Promise<T>): Promise<T> {
	try {
		return await db.transaction(async (cx) => {
			if (ms > 0)
				await cx.execute(sql`select set_config('statement_timeout', ${String(ms)}, true)`);
			return fn(cx);
		});
	} catch (e) {
		if (esCancelada(e)) throw new BusquedaLenta();
		throw e;
	}
}

/*
 * Pone (o cambia) el triaje de un evento: la marca de quien lo revisó y una
 * nota. Upsert por evento (uno por evento). Queda en la auditoría. El evento
 * tiene que existir (la FK lo exige); si no, se avisa sin romper.
 */
export async function fijarTriaje(
	quien: string,
	evento: string,
	estado: EstadoTriaje,
	nota: string | null,
	/* «api»: lo pone un token de escritura (lib/server/api/escritura.ts); no aparta de la inteligencia. */
	via: 'consola' | 'api' = 'consola'
): Promise<boolean> {
	const limpia = nota?.trim() ? nota.trim().slice(0, 2000) : null;
	return db.transaction(async (tx) => {
		const [ev] = await tx
			.select({ id: s.eventos.id })
			.from(s.eventos)
			.where(eq(s.eventos.id, evento));
		if (!ev) return false;
		await tx
			.insert(s.triaje)
			.values({ evento, estado, nota: limpia, quien, via })
			.onConflictDoUpdate({
				target: s.triaje.evento,
				set: { estado, nota: limpia, quien, via, cuando: new Date() }
			});
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'event triage', detalle: { evento, estado, via } });
		return true;
	});
}

/* Quita el triaje de un evento (vuelve a «sin triar»). Queda en la auditoría. */
export async function quitarTriaje(quien: string, evento: string): Promise<void> {
	await db.transaction(async (tx) => {
		await tx.delete(s.triaje).where(eq(s.triaje.evento, evento));
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'event triage removed', detalle: { evento } });
	});
}

/* ---------------------------------------------------------------------------
 * Reglas de triaje automático (gratis). El cotejo y la aplicación al recibir
 * viven en triaje-auto.ts; aquí solo el CRUD con su auditoría. Cada cambio de
 * una regla es una decisión de una persona: deja su línea.
 * ------------------------------------------------------------------------- */

export type DatosReglaTriaje = {
	criterio: CriterioTriaje;
	valor: string;
	estado: EstadoTriaje;
	nota: string | null;
};

/* Todas las reglas de triaje, de la más antigua a la más nueva (orden en que casan). */
export function reglasTriaje() {
	return db.select().from(s.reglasTriaje).orderBy(asc(s.reglasTriaje.creado));
}

/* Crea una regla de triaje automático. Devuelve su id. */
export async function crearReglaTriaje(quien: string, v: DatosReglaTriaje): Promise<string> {
	const valor = v.valor.trim();
	const nota = v.nota?.trim() ? v.nota.trim().slice(0, 2000) : null;
	return db.transaction(async (tx) => {
		const [f] = await tx
			.insert(s.reglasTriaje)
			.values({ criterio: v.criterio, valor, estado: v.estado, nota, quien })
			.returning({ id: s.reglasTriaje.id });
		await tx.insert(s.auditoria).values({
			quien,
			accion: 'triage rule created',
			detalle: { criterio: v.criterio, valor, estado: v.estado }
		});
		return f.id;
	});
}

/* Borra una regla de triaje. Los triajes que ya puso se quedan (son del evento). false si ya no está. */
export async function borrarReglaTriaje(quien: string, id: string): Promise<boolean> {
	return db.transaction(async (tx) => {
		const [f] = await tx
			.delete(s.reglasTriaje)
			.where(eq(s.reglasTriaje.id, id))
			.returning({ criterio: s.reglasTriaje.criterio, valor: s.reglasTriaje.valor });
		if (!f) return false;
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'triage rule deleted', detalle: { id, ...f } });
		return true;
	});
}

/* Enciende o apaga una regla de triaje sin tocar el resto. false si ya no existe. */
export async function cambiarActivaReglaTriaje(
	quien: string,
	id: string,
	activa: boolean
): Promise<boolean> {
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.reglasTriaje)
			.set({ activa })
			.where(eq(s.reglasTriaje.id, id))
			.returning({ id: s.reglasTriaje.id });
		if (!f) return false;
		await tx.insert(s.auditoria).values({
			quien,
			accion: activa ? 'triage rule enabled' : 'triage rule disabled',
			detalle: { id }
		});
		return true;
	});
}

/*
 * Agrupa eventos repetidos para bajar el ruido visual: los que comparten IP de
 * origen, trampa y acción se colapsan en una fila, con su cuenta, el más
 * reciente como representante (la lista llega del más nuevo al más viejo) y el
 * lapso que cubren. Es solo una ayuda de la vista, sobre la página ya traída
 * (no toca la consulta ni la base): la cuenta es de lo que hay en pantalla. Con
 * eventos agrupados el triaje por evento se oculta (se marcaría el
 * representante, no el grupo).
 */
export type EventoAgrupado = EventoConsola & {
	repeticiones: number;
	desde: string;
	hasta: string;
};

export function agruparEventos(eventos: EventoConsola[]): EventoAgrupado[] {
	const grupos = new Map<string, EventoAgrupado>();
	const orden: string[] = [];
	for (const e of eventos) {
		const clave = `${e.origen.ip ?? '∅'}|${e.trampa.id}|${e.accion}`;
		const g = grupos.get(clave);
		if (!g) {
			grupos.set(clave, { ...e, repeticiones: 1, desde: e.cuando, hasta: e.cuando });
			orden.push(clave);
		} else {
			g.repeticiones++;
			if (e.cuando < g.desde) g.desde = e.cuando;
			if (e.cuando > g.hasta) g.hasta = e.cuando;
		}
	}
	return orden.map((k) => grupos.get(k)!);
}

/*
 * El perfil de una IP de origen: todo lo que ha hecho esa IP en el nodo, para
 * investigarla de un vistazo (cuántos eventos, desde cuándo, qué trampas tocó,
 * qué acciones, su geo) y los últimos eventos. Lectura. La IP se busca EXACTA
 * (no por prefijo como el filtro de la lista). Sin enriquecimiento externo
 * (AbuseIPDB/GreyNoise): eso es de pago y vive en el detalle del evento; aquí
 * solo la geolocalización local, que es gratis. null si no hay ningún evento.
 */
export async function perfilDeIp(ip: string) {
	const limpia = ip.trim();
	if (!limpia) return null;
	/* Las visitas de un escáner conocido no son actividad de esta IP: aparte, y sin sumar. */
	const deLaIp = and(eq(s.eventos.ip, limpia), isNull(s.eventos.escaner));
	/*
	 * Las cinco lecturas son independientes: van en paralelo (una sola espera, no
	 * cinco seguidas), que importa para una IP con muchísimos eventos. La de
	 * «recientes» se apoya en el índice compuesto (ip, cuando) para el ORDER BY …
	 * LIMIT. Las fechas salen como el resto de la consola: ISO con .toISOString().
	 */
	const [tot, porTrampa, porAccion, porSeveridad, recientesFilas, apartadas] = await Promise.all([
		db
			.select({
				n: sql<number>`count(*)::int`,
				primera: sql<string>`min(${s.eventos.cuando})`,
				ultima: sql<string>`max(${s.eventos.cuando})`
			})
			.from(s.eventos)
			.where(deLaIp),
		db
			.select({ id: s.eventos.trampa, nombre: s.trampas.nombre, n: sql<number>`count(*)::int` })
			.from(s.eventos)
			.leftJoin(s.trampas, eq(s.trampas.id, s.eventos.trampa))
			.where(deLaIp)
			.groupBy(s.eventos.trampa, s.trampas.nombre)
			.orderBy(desc(sql`count(*)`)),
		db
			.select({ accion: s.eventos.accion, n: sql<number>`count(*)::int` })
			.from(s.eventos)
			.where(deLaIp)
			.groupBy(s.eventos.accion)
			.orderBy(desc(sql`count(*)`)),
		db
			.select({ severidad: s.eventos.severidad, n: sql<number>`count(*)::int` })
			.from(s.eventos)
			.where(deLaIp)
			.groupBy(s.eventos.severidad),
		db
			.select({ ...COLUMNAS, ...COLUMNAS_TRIAJE })
			.from(s.eventos)
			.leftJoin(s.triaje, eq(s.triaje.evento, s.eventos.id))
			.where(deLaIp)
			.orderBy(desc(s.eventos.cuando))
			.limit(50),
		db
			.select({
				escaner: s.eventos.escaner,
				n: sql<number>`count(*)::int`,
				primera: sql<string>`min(${s.eventos.cuando})`,
				ultima: sql<string>`max(${s.eventos.cuando})`
			})
			.from(s.eventos)
			.where(and(eq(s.eventos.ip, limpia), isNotNull(s.eventos.escaner)))
			.groupBy(s.eventos.escaner)
	]);
	const t0 = tot[0];
	if ((!t0 || !t0.n) && !apartadas.length) return null;
	/* Sin nada más que visitas de escáner, las fechas son las suyas y los recuentos, cero. */
	const fechas = (k: 'primera' | 'ultima') =>
		t0?.n
			? t0[k]
			: new Date(
					Math[k === 'primera' ? 'min' : 'max'](...apartadas.map((a) => new Date(a[k]).getTime()))
				).toISOString();
	const peor = porSeveridad.reduce<Severidad>(
		(a, r) =>
			SEVERIDADES.indexOf(r.severidad as Severidad) > SEVERIDADES.indexOf(a)
				? (r.severidad as Severidad)
				: a,
		'baja'
	);
	const recientes = recientesFilas.map((f) => conAlerta(f));
	return {
		total: t0?.n ?? 0,
		/* min/max de timestamptz: el driver lo da como Date; a ISO canónico para el navegador. */
		primera: new Date(fechas('primera')).toISOString(),
		ultima: new Date(fechas('ultima')).toISOString(),
		/* Lo que no se cuenta arriba: las visitas de un escáner conocido desde esta IP. */
		escaneres: apartadas.map((a) => ({ escaner: a.escaner!, n: a.n })),
		peor,
		trampas: porTrampa,
		acciones: porAccion,
		severidades: porSeveridad,
		recientes,
		geo: (await geoDe(recientes))[limpia] ?? null,
		/* La IP es la del motor de contenedores de un sensor, no la de un atacante. */
		oculta: recientes.some((e) => e.origen.oculta === true)
	};
}

/*
 * Los eventos de una IP para su película (lib/pelicula.ts), del primero al
 * último: hasta los 3000 más recientes, sin las visitas de escáner ni las
 * pruebas. La película se calcula sobre ellos en la página.
 */
export const MAX_EVENTOS_PELICULA = 3000;
export async function eventosParaPelicula(ip: string): Promise<EventoConsola[]> {
	const filas = await db
		.select(COLUMNAS)
		.from(s.eventos)
		.where(and(eq(s.eventos.ip, ip.trim()), isNull(s.eventos.escaner), eq(s.eventos.prueba, false)))
		.orderBy(desc(s.eventos.cuando))
		.limit(MAX_EVENTOS_PELICULA);
	return filas.map((f) => conAlerta(f)).reverse();
}

/*
 * El perfil de un usuario (el que probó el atacante): todo lo que ha hecho ese
 * usuario en el nodo, para ver de un vistazo el reúso de credenciales entre IPs
 * (p. ej. «root» probado desde media internet). Igual que perfilDeIp pero por
 * `usuario`; en vez de una geo, las IP de origen desde las que se usó (con su
 * geo). Lectura, gratis. null si no hay ningún evento con ese usuario.
 */
export async function perfilDeUsuario(usuario: string) {
	if (!usuario.trim()) return null;
	/* Igualdad por el valor CRUDO: el usuario se guarda verbatim y puede llevar
	 * espacios; trim() solo vale para descartar el vacío, no para el cotejo. */
	const delUsuario = eq(s.eventos.usuario, usuario);
	const [tot, porTrampa, porAccion, porSeveridad, porOrigen, recientesFilas] = await Promise.all([
		db
			.select({
				n: sql<number>`count(*)::int`,
				primera: sql<string>`min(${s.eventos.cuando})`,
				ultima: sql<string>`max(${s.eventos.cuando})`
			})
			.from(s.eventos)
			.where(delUsuario),
		db
			.select({ id: s.eventos.trampa, nombre: s.trampas.nombre, n: sql<number>`count(*)::int` })
			.from(s.eventos)
			.leftJoin(s.trampas, eq(s.trampas.id, s.eventos.trampa))
			.where(delUsuario)
			.groupBy(s.eventos.trampa, s.trampas.nombre)
			.orderBy(desc(sql`count(*)`)),
		db
			.select({ accion: s.eventos.accion, n: sql<number>`count(*)::int` })
			.from(s.eventos)
			.where(delUsuario)
			.groupBy(s.eventos.accion)
			.orderBy(desc(sql`count(*)`)),
		db
			.select({ severidad: s.eventos.severidad, n: sql<number>`count(*)::int` })
			.from(s.eventos)
			.where(delUsuario)
			.groupBy(s.eventos.severidad),
		/*
		 * Las IP de origen desde las que se usó el usuario, las más activas primero.
		 * `oculta` marca la IP del motor de contenedores (no es la de un atacante): el
		 * flag vive en la línea firmada, así que se saca con bool_or sobre el JSON. Se
		 * piden 21 para saber si hay más de 20 sin un count aparte.
		 */
		db
			.select({
				ip: s.eventos.ip,
				n: sql<number>`count(*)::int`,
				oculta: sql<boolean>`bool_or((${lineaJson(s.eventos.linea)} #>> '{origen,oculta}') = 'true')`
			})
			.from(s.eventos)
			.where(and(delUsuario, isNotNull(s.eventos.ip)))
			.groupBy(s.eventos.ip)
			.orderBy(desc(sql`count(*)`))
			.limit(21),
		db
			.select({ ...COLUMNAS, ...COLUMNAS_TRIAJE })
			.from(s.eventos)
			.leftJoin(s.triaje, eq(s.triaje.evento, s.eventos.id))
			.where(delUsuario)
			.orderBy(desc(s.eventos.cuando))
			.limit(50)
	]);
	const t0 = tot[0];
	if (!t0 || !t0.n) return null;
	const peor = porSeveridad.reduce<Severidad>(
		(a, r) =>
			SEVERIDADES.indexOf(r.severidad as Severidad) > SEVERIDADES.indexOf(a)
				? (r.severidad as Severidad)
				: a,
		'baja'
	);
	const masOrigenes = porOrigen.length > 20;
	const origenesTop = porOrigen.slice(0, 20);
	const geos = await geoDe(origenesTop.map((o) => ({ origen: { ip: o.ip } }) as Evento));
	const recientes = recientesFilas.map((f) => conAlerta(f));
	return {
		total: t0.n,
		primera: new Date(t0.primera).toISOString(),
		ultima: new Date(t0.ultima).toISOString(),
		peor,
		trampas: porTrampa,
		acciones: porAccion,
		severidades: porSeveridad,
		origenes: origenesTop.map((o) => ({
			ip: o.ip as string,
			n: o.n,
			oculta: o.oculta === true,
			geo: geos[o.ip as string] ?? null
		})),
		/* Hay más de 20 IP de origen distintas (se muestra «20+»). */
		masOrigenes,
		recientes,
		/* Geo de TODOS los recientes (no solo del top de orígenes), para ListaEventos. */
		geosRecientes: await geoDe(recientes)
	};
}

type FiltroPlano = {
	desde?: Severidad;
	trampa?: string;
	origen?: string;
	usuario?: string;
	q?: string;
	triaje?: FiltroTriaje;
	escaner?: FiltroEscaner;
	/* El nombre EXACTO del atacante guardado al recibir (ARTEX, sqlmap…). */
	atacante?: string;
	quien?: FiltroQuien;
};

const columnasPlanas = {
	cuando: s.eventos.cuando,
	severidad: s.eventos.severidad,
	sensor: s.eventos.sensor,
	trampa: s.eventos.trampa,
	modulo: s.eventos.modulo,
	tipo: s.eventos.tipo,
	accion: s.eventos.accion,
	ip: s.eventos.ip,
	usuario: s.eventos.usuario,
	/* Enmascarada: el CSV no saca credenciales (credenciales-protegidas.ts). */
	contrasena: s.eventos.contrasenaMascara,
	conexionEstablecida: s.eventos.conexionEstablecida,
	alerta: s.eventos.alerta,
	prueba: s.eventos.prueba,
	escaner: s.eventos.escaner,
	triaje: s.triaje.estado,
	atacanteClase: s.eventos.atacanteClase,
	atacante: s.eventos.atacante
};

function condicionPlana(filtro: FiltroPlano) {
	const desde = SEVERIDADES.indexOf(filtro.desde ?? 'baja');
	const q = filtro.q?.trim();
	return and(
		inArray(s.eventos.severidad, SEVERIDADES.slice(desde)),
		filtro.trampa ? eq(s.eventos.trampa, filtro.trampa) : undefined,
		/* Lo del canario (canario.ts) es ruido en la lista; en la de una trampa, se ve. */
		filtro.trampa ? undefined : eq(s.eventos.canario, false),
		condicionOrigen(filtro.origen),
		filtro.usuario ? eq(s.eventos.usuario, filtro.usuario) : undefined,
		filtro.atacante ? eq(s.eventos.atacante, filtro.atacante) : undefined,
		condicionQuien(filtro.quien),
		condicionBusqueda(q),
		condicionEscaner(filtro.escaner),
		/* Una visita de un escáner no está por revisar: no es trabajo para nadie. */
		filtro.triaje === 'sin'
			? and(isNull(s.triaje.evento), isNull(s.eventos.escaner))
			: filtro.triaje
				? eq(s.triaje.estado, filtro.triaje)
				: undefined
	);
}

/*
 * Los eventos en columnas planas, para que el cliente se baje sus datos en CSV
 * (edición community: sacar tus datos tú mismo). Usa las COPIAS denormalizadas
 * (las mismas con las que se filtra), no la línea firmada: salen listas para una
 * hoja de cálculo sin parsear nada. Mismo filtro que `eventos`, con un tope alto.
 */
export async function eventosPlanos(filtro: FiltroPlano = {}, limite = 50_000) {
	return db
		.select(columnasPlanas)
		.from(s.eventos)
		.leftJoin(s.triaje, eq(s.triaje.evento, s.eventos.id))
		.where(condicionPlana(filtro))
		.orderBy(desc(s.eventos.cuando))
		.limit(limite);
}

type FilaConCursor = Awaited<ReturnType<typeof eventosPlanos>>[number] & {
	cursorCuando: string;
	cursorId: string;
};

/* Cuántos eventos se leen por consulta al exportar. */
export const LOTE_EXPORTACION = 1000;

/*
 * Lo que puede tardar cada lote de la exportación. Con búsqueda libre (`q`) cada lote es un
 * barrido con ILIKE sobre texto de hasta 64 KB por evento: sin tope, uno solo podía tener una
 * conexión del grupo ocupada sin límite. Es un `statement_timeout` local a la transacción del
 * lote (conTope), no de la conexión; si salta, el lote lanza BusquedaLenta y la descarga termina
 * con su última línea de aviso (csv-eventos.ts).
 */
export const TOPE_LOTE_EXPORTACION_MS = 60_000;

/*
 * Los mismos eventos, de a LOTE_EXPORTACION con cursor por (cuando, id) en vez de un solo
 * resultado: la descarga en CSV (routes/events/csv) escribe cada lote según lo lee y la memoria
 * no crece con el número de eventos (un evento puede llevar hasta 64 KB de texto del atacante).
 * El orden es el de siempre (más recientes primero; el id desempata). El cursor lleva el
 * `cuando` como texto de Postgres, con sus microsegundos: pasado por una Date de JavaScript
 * perdería los últimos tres dígitos y repetiría o saltaría eventos del mismo milisegundo.
 */
export async function* eventosPlanosPorLotes(
	filtro: FiltroPlano = {},
	lote = LOTE_EXPORTACION,
	topeMs = TOPE_LOTE_EXPORTACION_MS
): AsyncGenerator<Awaited<ReturnType<typeof eventosPlanos>>> {
	let cursor: { cuando: string; id: string } | null = null;
	for (;;) {
		const filas: FilaConCursor[] = await conTope(topeMs, (cx) =>
			cx
				.select({
					...columnasPlanas,
					cursorCuando: sql<string>`${s.eventos.cuando}::text`,
					cursorId: s.eventos.id
				})
				.from(s.eventos)
				.leftJoin(s.triaje, eq(s.triaje.evento, s.eventos.id))
				.where(
					and(
						condicionPlana(filtro),
						cursor
							? sql`(${s.eventos.cuando}, ${s.eventos.id}) < (${cursor.cuando}::timestamptz, ${cursor.id}::uuid)`
							: undefined
					)
				)
				.orderBy(desc(s.eventos.cuando), desc(s.eventos.id))
				.limit(lote)
		);
		if (!filas.length) return;
		yield filas.map(({ cursorCuando: _c, cursorId: _i, ...resto }) => resto);
		if (filas.length < lote) return;
		const ultima = filas[filas.length - 1];
		cursor = { cuando: ultima.cursorCuando, id: ultima.cursorId };
	}
}

async function contarEventos() {
	const [{ n }] = await db.select({ n: sql<number>`count(*)::int` }).from(s.eventos);
	return n;
}
/*
 * El «de N» de Events: contar toda la tabla (millones de filas) en cada carga
 * costaba más que la propia lista. Vale el recuento de hace 5 minutos.
 */
const total = calculoEnFondo('total-eventos', 5 * 60_000, contarEventos, 0);
export const totalEventos = () => total.leerEsperando();

/*
 * Los recuentos del día de Inicio (cifras, peor severidad por trampa y los 5 orígenes
 * con más eventos). Con miles de orígenes al día son 2 s de base en cada carga; en
 * Inicio valen los de hace un minuto (resumen con enFondo). Los 8 últimos eventos
 * siguen saliendo al momento.
 */
async function cifrasDelDia(ahora: number) {
	const delDia = and(
		gte(s.eventos.cuando, new Date(ahora - DIA)),
		isNull(s.eventos.escaner),
		eq(s.eventos.canario, false)
	);
	const [cuenta] = await db
		.select({
			eventos: sql<number>`count(*)::int`,
			criticos: sql<number>`(count(*) filter (where ${s.eventos.severidad} = 'critica'))::int`,
			origenes: sql<number>`count(distinct ${s.eventos.ip})::int`,
			/* Lo que les costó a los atacantes del día (coste.ts), para el inicio. */
			retenidoMs: sql<number>`coalesce(sum(${s.eventos.retenidoMs}), 0)::bigint`.mapWith(Number),
			bytesEnviados: sql<number>`coalesce(sum(${s.eventos.bytesEnviados}), 0)::bigint`.mapWith(
				Number
			)
		})
		.from(s.eventos)
		.where(delDia);

	const peor = (a: string | undefined, b: string) =>
		!a || SEVERIDADES.indexOf(b as Severidad) > SEVERIDADES.indexOf(a as Severidad) ? b : a;
	const peorDe = (xs: string[]) => xs.reduce<string | undefined>(peor, undefined) ?? 'baja';

	const peorPorTrampa: Record<string, string> = {};
	for (const f of await db
		.select({
			trampa: s.eventos.trampa,
			severidades: sql<string[]>`array_agg(distinct ${s.eventos.severidad})`
		})
		.from(s.eventos)
		.where(delDia)
		.groupBy(s.eventos.trampa))
		peorPorTrampa[f.trampa] = peorDe(f.severidades);

	const top5 = await db
		.select({
			ip: s.eventos.ip,
			eventos: sql<number>`count(*)::int`,
			severidades: sql<string[]>`array_agg(distinct ${s.eventos.severidad})`
		})
		.from(s.eventos)
		.where(and(delDia, isNotNull(s.eventos.ip)))
		.groupBy(s.eventos.ip)
		.orderBy(desc(sql`count(*)`))
		.limit(5);
	/*
	 * oculta: la IP es la del motor de contenedores de un sensor, no la de un atacante.
	 * Va en la línea cruda. Es de la IP, no de un evento suelto (todos los de esa IP la
	 * llevan), así que basta mirar sus últimos eventos del día, que salen del índice
	 * (ip, cuando). Antes se pasaba una expresión regular por la línea de todos los
	 * eventos del día (V07 otra vez).
	 */
	const top = await Promise.all(
		top5.map(async (o) => {
			const ultimos = db
				.select({ linea: s.eventos.linea })
				.from(s.eventos)
				.where(and(delDia, eq(s.eventos.ip, o.ip!)))
				.orderBy(desc(s.eventos.cuando))
				.limit(10)
				.as('ultimos');
			const [f] = await db
				.select({
					oculta: sql<boolean>`bool_or(${ultimos.linea} ~ '"oculta"[[:space:]]*:[[:space:]]*true')`
				})
				.from(ultimos);
			return { ip: o.ip!, eventos: o.eventos, peor: peorDe(o.severidades), oculta: !!f?.oculta };
		})
	);

	return { cuenta, peorPorTrampa, top };
}
const cifrasInicio = calculoEnFondo<Awaited<ReturnType<typeof cifrasDelDia>> | null>(
	'inicio-dia',
	60_000,
	() => cifrasDelDia(Date.now()),
	null
);

export async function resumen({ enFondo = false } = {}) {
	const ahora = Date.now();
	/*
	 * Inicio cuenta lo que ha tocado las trampas: una visita de un escáner no lo es.
	 * Ni el canario (canario.ts), que comprueba las trampas cada pocas horas.
	 *
	 * Los recuentos, en SQL; a memoria solo los 8 últimos. Antes se leían y parseaban
	 * todos los eventos del día, con el texto del atacante (hasta 64 KB cada uno), en
	 * cada carga de Inicio: un atacante con líneas largas tumbaba la consola (V07).
	 */
	const ultimos = (
		await db
			.select(COLUMNAS)
			.from(s.eventos)
			.where(
				and(
					gte(s.eventos.cuando, new Date(ahora - DIA)),
					isNull(s.eventos.escaner),
					eq(s.eventos.canario, false)
				)
			)
			.orderBy(desc(s.eventos.cuando))
			.limit(8)
	).map((f) => conAlerta(f));
	const { cuenta, peorPorTrampa, top } =
		(enFondo ? await cifrasInicio.leerEsperando() : null) ?? (await cifrasDelDia(ahora));

	/* Sin los retirados: no tienen trampas ni van a latir, y en Inicio saldrían como caídos. */
	const sensores = await db
		.select()
		.from(s.sensores)
		.where(isNull(s.sensores.retirado))
		.orderBy(s.sensores.creado);
	const todas = await db.select().from(s.trampas).orderBy(s.trampas.creado);
	/* Una trampa a mano sale con el sensor que recibe su señal, y dice en qué destino está. */
	const destinos = new Map(
		(await db.select({ id: s.destinos.id, nombre: s.destinos.nombre }).from(s.destinos)).map(
			(d) => [d.id, d.nombre]
		)
	);
	/* Lo que ve el cliente de cada una (§8.2): «activa» es comprobada, y nada más. */
	const estados = await estadosVisibles(ahora);
	const trampas = todas.flatMap((t) => {
		const estado = estados.get(t.id);
		return estado ? [{ ...t, estado }] : [];
	});
	const [primera] = await db
		.select({ objetivo: s.aprobaciones.objetivo })
		.from(s.aprobaciones)
		.where(eq(s.aprobaciones.estado, 'pendiente'))
		.orderBy(desc(s.aprobaciones.creado))
		.limit(1);

	const geos = await geoDe(top.map((o) => ({ origen: { ip: o.ip } }) as Evento));
	/* Primeros pasos: lo que ya ha pasado alguna vez, aunque ahora esté parado. */
	const [{ salidas }] = await db.select({ salidas: sql<number>`count(*)::int` }).from(s.salidas);

	return {
		ahora,
		geo: await mapaInicio.leerEsperando(),
		pasos: {
			sensor: sensores.some((x) => x.ultimoLatido !== null),
			trampa: todas.length > 0,
			probada: todas.some((t) => t.colocacion === 'comprobada'),
			avisos: salidas > 0
		},
		cifras: {
			eventos: cuenta?.eventos ?? 0,
			criticos: cuenta?.criticos ?? 0,
			origenes: cuenta?.origenes ?? 0,
			retenidoMs: cuenta?.retenidoMs ?? 0,
			bytesEnviados: cuenta?.bytesEnviados ?? 0,
			activos: trampas.filter((t) => t.estado.activa).length,
			total: trampas.length
		},
		primera: primera ?? null,
		ultimos,
		origenes: top.map((o) => ({ ...o, geo: geos[o.ip] ?? null })),
		sensores: sensores.map((x) => ({
			id: x.id,
			nombre: x.nombre,
			red: redYVlan(x.red, x.vlan),
			vivo: vivo(x.ultimoLatido, ahora),
			ultimoLatido: x.ultimoLatido?.toISOString() ?? null,
			avisos: avisosSensor(x.capacidades),
			trampas: trampas
				.filter((y) => y.sensor === x.id)
				.map((y) => ({
					id: y.id,
					nombre: y.nombre,
					tipo: y.tipo,
					donde: y.donde,
					estado: y.estado,
					peor: peorPorTrampa[y.id] ?? null,
					aMano: EJECUTORES[y.ejecutor]?.corre === 'consola',
					destino: (y.destino && destinos.get(y.destino)) ?? null
				}))
		})),
		nombres: Object.fromEntries(trampas.map((x) => [x.id, x.nombre]))
	};
}

/*
 * Los eventos de cada trampa desde una fecha (sin escáneres), como subconsulta para
 * un left join: una sola pasada por el índice de «cuando». Antes era un count(*)
 * por trampa que iba a la tabla fila a fila: con 128 trampas y 128 000 eventos al
 * día, segundos de disco en cada carga de Trampas o del mapa.
 */
export const eventosPorTrampaDesde = (desde: Date) =>
	db
		.select({ trampa: s.eventos.trampa, eventos: sql<number>`count(*)::int`.as('eventos') })
		.from(s.eventos)
		.where(and(gte(s.eventos.cuando, desde), isNull(s.eventos.escaner)))
		.groupBy(s.eventos.trampa)
		.as('cuentas');

/* La lista de Trampas: cada una con sus eventos de las últimas 24 h y lo que ve el cliente (§8.2). */
export async function trampasConEventos() {
	const desde = new Date(Date.now() - DIA);
	const cuentas = eventosPorTrampaDesde(desde);
	const filas = await db
		.select({
			id: s.trampas.id,
			nombre: s.trampas.nombre,
			modulo: s.trampas.modulo,
			tipo: s.trampas.tipo,
			donde: s.trampas.donde,
			activo: s.trampas.activo,
			ejecutor: s.trampas.ejecutor,
			colocacion: s.trampas.colocacion,
			plantilla: s.trampas.plantilla,
			sensorNombre: s.sensores.nombre,
			destinoNombre: s.destinos.nombre,
			eventos: sql<number>`coalesce(${cuentas.eventos}, 0)::int`
		})
		.from(s.trampas)
		.innerJoin(s.sensores, eq(s.sensores.id, s.trampas.sensor))
		.leftJoin(s.destinos, eq(s.destinos.id, s.trampas.destino))
		.leftJoin(cuentas, eq(cuentas.trampa, s.trampas.id))
		.orderBy(s.trampas.creado);
	const estados = filas.length ? await estadosVisibles() : new Map<string, EstadoVisible>();
	return filas.flatMap((f) => {
		const estado = estados.get(f.id);
		/*
		 * Una trampa a mano (manual@1) no la pone ningún sensor: la pone el
		 * cliente en su destino, y no se para (§6.3). Su sensor es el que
		 * recibe su señal.
		 */
		const aMano = EJECUTORES[f.ejecutor]?.corre === 'consola';
		/* La pone la consola por la conexión del tenant (graph@1): tampoco es de un sensor. */
		const conector = EJECUTORES[f.ejecutor]?.clase === 'conector';
		const pausable = EJECUTORES[f.ejecutor]?.pausable ?? false;
		/* Por qué conector va: la lista dice «Intune» o «Microsoft 365». */
		const intune = f.ejecutor === 'intune@1';
		return estado ? [{ ...f, estado, aMano, conector, intune, pausable }] : [];
	});
}

/* Cuántas trampas hay puestas de un módulo (la ficha del catálogo dice si ya está en uso). */
export async function contarTrampasDe(modulo: string) {
	const [f] = await db
		.select({ n: sql<number>`count(*)::int` })
		.from(s.trampas)
		.where(eq(s.trampas.modulo, modulo));
	return f?.n ?? 0;
}

/*
 * De cada módulo, cuántas trampas hay puestas y cuántas están en marcha: activas y recibiendo
 * su señal (recibe, el mismo criterio que el resto de la consola). El catálogo lo enseña (D11).
 */
export async function usoDeModulos(): Promise<
	Map<string, { instaladas: number; enMarcha: number }>
> {
	const uso = new Map<string, { instaladas: number; enMarcha: number }>();
	for (const t of await trampasConEventos()) {
		const u = uso.get(t.modulo) ?? { instaladas: 0, enMarcha: 0 };
		u.instaladas++;
		if (t.activo && recibe(t.estado)) u.enMarcha++;
		uso.set(t.modulo, u);
	}
	return uso;
}

export async function existeTrampa(id: string) {
	return (
		(await db.select({ id: s.trampas.id }).from(s.trampas).where(eq(s.trampas.id, id))).length > 0
	);
}

/*
 * Lo que hace falta para quitar lo sembrado sin la fila (§9.1): los pasos de
 * retirada con su lenguaje y sus variables. Va en la auditoría cada vez que
 * se generan los pasos de una trampa a mano: tras una vuelta atrás, la
 * consola anterior la retira borrando la fila, y con ella trampas.manual; la
 * auditoría solo crece.
 */
export const paraRetirar = (p: PasosGenerados) => ({
	lenguaje: p.lenguaje,
	variables: p.variables,
	pasos: p.retirada
});

/*
 * Guarda una trampa nueva con su línea de auditoría: dónde (destino), cómo
 * (vía y ejecutor) y qué sensor la despliega o recibe su señal, que ya ha
 * decidido el elector (alta.ts). Una a mano llega con sus pasos (manual), la
 * trampa de la que recibe la señal (senalTrampa) y su «donde»; en la
 * auditoría van la huella de los pasos y lo que hace falta para quitarla
 * (paraRetirar), no todos los pasos. Dentro de la transacción del alta, si se
 * le pasa. false si ya hay una trampa con ese id (dos altas a la vez).
 */
export async function crearTrampa(
	quien: string,
	v: {
		id: string;
		nombre: string;
		modulo: string;
		tipo: TipoTrampa;
		destino: string;
		/* La vía con que se pone, con su id de hoy: un v2 puede llamarla de otra forma. */
		via: string;
		ejecutor: string;
		sensor: string;
		parametros: Record<string, unknown>;
		manual?: PasosGenerados;
		senalTrampa?: string | null;
		donde?: string;
		/* La plantilla de la que sale, si se pone desde una (contrato, plantilla.ts). */
		plantilla?: string;
		/* La dirección de la máquina en la que se publica; sin ella, en todas. */
		escucha?: string | null;
	},
	bd?: Tx
): Promise<boolean> {
	const { manual, donde = 'desplegando…', ...fila } = v;
	const crear = async (tx: Tx) => {
		const [f] = await tx
			.insert(s.trampas)
			.values({ ...fila, donde, ...(manual ? { manual } : {}) })
			.onConflictDoNothing({ target: s.trampas.id })
			.returning({ id: s.trampas.id });
		if (!f) return false;
		await tx.insert(s.auditoria).values({
			quien,
			accion: 'decoy created',
			detalle: {
				...fila,
				...(manual ? { pasos: manual.sha256, retirar: paraRetirar(manual) } : {})
			}
		});
		return true;
	};
	return bd ? crear(bd) : db.transaction(crear);
}

/*
 * Las aprobaciones que se enseñan de golpe en Responses. Las pendientes las crea
 * el motor con cada evento que cae en una regla con aprobación: con un atacante
 * ruidoso y nadie mirando pueden ser miles, y la página las cargaba (con la línea
 * de cada evento) todas. Salen las más recientes; `masPendientes` dice cuántas
 * quedan fuera (las decididas hoy dejan paso a las siguientes).
 */
export const FILAS_APROBACIONES = 200;

export async function reglasYAprobaciones() {
	const reglas = await db.select().from(s.reglas).orderBy(s.reglas.creado);
	const [{ total }] = await db
		.select({ total: sql<number>`count(*)::int` })
		.from(s.aprobaciones)
		.where(eq(s.aprobaciones.estado, 'pendiente'));
	const pendientes = await db
		.select({
			id: s.aprobaciones.id,
			regla: s.aprobaciones.regla,
			respuesta: s.aprobaciones.respuesta,
			objetivo: s.aprobaciones.objetivo,
			cuando: s.aprobaciones.creado,
			linea: s.eventos.linea
		})
		.from(s.aprobaciones)
		.innerJoin(s.eventos, eq(s.eventos.id, s.aprobaciones.evento))
		.where(eq(s.aprobaciones.estado, 'pendiente'))
		.orderBy(desc(s.aprobaciones.creado))
		.limit(FILAS_APROBACIONES);
	return {
		reglas,
		masPendientes: Math.max(0, total - pendientes.length),
		pendientes: pendientes.map(({ linea, cuando, ...a }) => ({
			...a,
			cuando: cuando.toISOString(),
			evento: evento(linea)
		}))
	};
}

export async function decidirAprobacion(quien: string, id: string, aprobar: boolean) {
	if (!/^[0-9a-f-]{36}$/.test(id)) return null;
	return db.transaction(async (tx) => {
		const [a] = await tx
			.update(s.aprobaciones)
			.set({
				estado: aprobar ? 'aprobada' : 'rechazada',
				decididoPor: quien,
				decididoEn: new Date()
			})
			.where(and(eq(s.aprobaciones.id, id), eq(s.aprobaciones.estado, 'pendiente')))
			.returning();
		if (!a) return null;
		await tx.insert(s.auditoria).values({
			quien,
			accion: aprobar ? 'response approved' : 'response rejected',
			detalle: { aprobacion: a.id, respuesta: a.respuesta, objetivo: a.objetivo }
		});
		return a;
	});
}

/* Filas por página de Lists: con la lista común del panel, la negra llega a decenas de miles. */
export const FILAS_LISTAS = 200;

/*
 * Una página de la lista negra o de la blanca y los recuentos de las dos, contados en
 * la base (antes se leía la tabla entera para contar y filtrar en memoria y la página
 * enseñaba todas las filas). `excluir` son los ids ya pasados a Orígenes conocidos: no
 * salen en la blanca ni se cuentan en ella. Páginas desde 1; una fuera de rango se
 * ajusta a la última.
 */
export async function listasDe(
	lista: 'negra' | 'blanca',
	opciones: { pagina?: number; excluir?: number[] } = {}
) {
	const ids = (opciones.excluir ?? []).filter((n) => Number.isSafeInteger(n));
	/* Solo enteros seguros, en UN parámetro (literal de array de Postgres como texto): sin un parámetro por id (Postgres admite 65.535) ni SQL escrito a mano. */
	const noPasada = ids.length
		? sql`${s.listas.id} <> all(${`{${ids.join(',')}}`}::bigint[])`
		: sql`true`;
	const [c] = await db
		.select({
			negra: sql<number>`(count(*) filter (where ${s.listas.lista} = 'negra'))::int`,
			blanca: sql<number>`(count(*) filter (where ${s.listas.lista} = 'blanca' and ${noPasada}))::int`,
			blancasLocales: sql<number>`(count(*) filter (where ${s.listas.lista} = 'blanca' and ${s.listas.ambito} = 'local'))::int`
		})
		.from(s.listas);
	const total = lista === 'blanca' ? c.blanca : c.negra;
	const paginas = Math.max(1, Math.ceil(total / FILAS_LISTAS));
	const pagina = Math.min(Math.max(1, Math.trunc(opciones.pagina ?? 1) || 1), paginas);
	const filas = await db
		.select()
		.from(s.listas)
		.where(and(eq(s.listas.lista, lista), lista === 'blanca' ? noPasada : undefined))
		.orderBy(desc(s.listas.creado), desc(s.listas.id))
		.limit(FILAS_LISTAS)
		.offset((pagina - 1) * FILAS_LISTAS);
	return {
		entradas: filas.map((l) => ({ ...l, caduca: l.caduca?.toISOString() ?? null })),
		pagina,
		paginas,
		cuentas: { negra: c.negra, blanca: c.blanca },
		blancasLocales: c.blancasLocales
	};
}

export async function anadirALista(
	quien: string,
	v: {
		valor: string;
		clase: 'ip' | 'red' | 'dominio';
		lista: 'negra' | 'blanca';
		motivo: string;
		caduca: Date | null;
	}
) {
	return db.transaction(async (tx) => {
		const [fila] = await tx
			.insert(s.listas)
			.values({ ...v, ambito: 'local', quien })
			.onConflictDoNothing()
			.returning();
		if (!fila) return false;
		await tx.insert(s.auditoria).values({
			quien,
			accion: `added to ${v.lista === 'blanca' ? 'allowlist' : v.lista === 'negra' ? 'blocklist' : 'list ' + v.lista}`,
			detalle: v
		});
		return true;
	});
}

export type Comparticion = { compartir: boolean; recibir: boolean };

export const comparticion = () =>
	ajuste<Comparticion>('comparticion', { compartir: false, recibir: false });

export async function guardarComparticion(quien: string, valor: Comparticion) {
	await db.transaction(async (tx) => {
		await tx
			.insert(s.ajustes)
			.values({ clave: 'comparticion', valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
		await tx.insert(s.auditoria).values({ quien, accion: 'sharing changed', detalle: valor });
	});
}

/*
 * Compartir el detalle de cada evento con SeguridadSI (detalle-compartido.ts): ruta, prompt,
 * user-agent y la línea con las credenciales enmascaradas, para el mapa de ataques privado
 * del panel. Apagado de serie; el panel solo lo acepta de los sensores que opera SeguridadSI.
 */
export const compartirDetalle = () => ajuste<boolean>('compartir-detalle', false);

export async function guardarCompartirDetalle(quien: string, activo: boolean) {
	await db.transaction(async (tx) => {
		await tx
			.insert(s.ajustes)
			.values({ clave: 'compartir-detalle', valor: activo })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor: activo } });
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'full event detail sharing changed', detalle: { activo } });
	});
}

/*
 * Latido mínimo (docs/seguridad/flujo-de-datos.md): con él, el latido al panel solo lleva lo
 * que hace falta para la licencia y las actualizaciones (canal.ts, latido). Apagado de serie:
 * las cifras sirven a SeguridadSI para ver un nodo caído o una trampa parada sin entrar.
 */
export const latidoMinimo = () => ajuste<boolean>('latido-minimo', false);

export async function guardarLatidoMinimo(quien: string, activo: boolean) {
	await db.transaction(async (tx) => {
		await tx
			.insert(s.ajustes)
			.values({ clave: 'latido-minimo', valor: activo })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor: activo } });
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'minimal heartbeat', detalle: { activo } });
	});
}

/*
 * Aviso de versión nueva (solo nodos sin gestión; lo mueve lib/server/actualizaciones).
 * El interruptor lo ve la persona en Ajustes; por defecto, activado.
 */
export const buscarActualizaciones = () => ajuste<boolean>('buscar-actualizaciones', true);

export async function guardarBuscarActualizaciones(quien: string, activo: boolean) {
	await db.transaction(async (tx) => {
		await tx
			.insert(s.ajustes)
			.values({ clave: 'buscar-actualizaciones', valor: activo })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor: activo } });
		await tx.insert(s.auditoria).values({ quien, accion: 'version notice', detalle: { activo } });
	});
}

/* La versión nueva vista en el repo público, o { version: null } si no hay o no aplica. */
export const actualizacionDisponible = () =>
	ajuste<{ version: string | null }>('actualizacion-disponible', { version: null });

/*
 * La última vez que este nodo miró si había versión nueva, y qué encontró. Solo nodos sin
 * panel. `red`: si llegó a leer lo publicado; `rechazada`: por qué no se aceptó la versión
 * firmada (firma, edición…), si pasó.
 */
export type ComprobacionVersion = {
	cuando: string;
	red: boolean;
	version: string | null;
	rechazada: string | null;
};

export const comprobacionVersion = () =>
	ajuste<ComprobacionVersion | null>('actualizacion-comprobada', null);

export async function guardarComprobacionVersion(valor: ComprobacionVersion) {
	await db
		.insert(s.ajustes)
		.values({ clave: 'actualizacion-comprobada', valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

export async function guardarActualizacionDisponible(version: string | null) {
	const valor = { version };
	await db
		.insert(s.ajustes)
		.values({ clave: 'actualizacion-disponible', valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

/*
 * Auto-actualización (solo nodos sin gestión). Encendida de serie, sin registro ni correo
 * (D4 del plan del CRA, anexo I parte I 2.c): todo nodo Community instala las versiones
 * firmadas en cuanto salen, y la persona la puede apagar en Settings → Updates. Sin fila
 * guardada vale el valor por defecto, así que los nodos que nunca la tocaron quedan
 * encendidos; quien la apagó a mano lo tiene guardado y se le respeta. El registro gratuito
 * (registro.ts) ya no la enciende: solo apunta el correo, si lo hay. `decidido` marca que ya
 * se le preguntó por el registro, para no insistir con el aviso de primer arranque.
 */
export type AutoActualizar = {
	decidido: boolean;
	activo: boolean;
	correo: string | null;
	consentimiento: string | null;
};

export const autoActualizar = () =>
	ajuste<AutoActualizar>('auto-actualizar', {
		decidido: false,
		activo: true,
		correo: null,
		consentimiento: null
	});

export async function guardarAutoActualizar(quien: string, valor: AutoActualizar) {
	await db.transaction(async (tx) => {
		await tx
			.insert(s.ajustes)
			.values({ clave: 'auto-actualizar', valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
		/* En la auditoría NO se guarda el correo, solo si se dio. */
		await tx.insert(s.auditoria).values({
			quien,
			accion: valor.activo ? 'auto-update enabled' : 'auto-update disabled',
			detalle: { correo: valor.correo ? 'dado' : 'no' }
		});
	});
}

/*
 * Webhook de eventos (edición community: «saca tus datos tú mismo»). Dispara
 * cada evento nuevo, tal cual, a una URL del cliente; él monta su fiabilidad
 * (NATS, su SIEM…) al otro lado. La entrega GESTIONADA y fiable (reglas,
 * reintentos, Sentinel/Teams/Slack/correo con formato) es de pago (Avisos y SIEM).
 * El secreto, si se pone, firma cada envío con HMAC-SHA256 para que el cliente
 * pueda comprobar que viene del nodo. Se guarda cifrado con la clave del nodo
 * (`secretoCifrado`, secretos.ts) y nunca vuelve a la página; `secreto` en claro
 * es el de antes de la 0.24.3, que se sigue leyendo y se cifra al guardar.
 */
export type Webhook = {
	url: string | null;
	activo: boolean;
	secreto: string | null;
	secretoCifrado?: string | null;
};

export const webhook = () =>
	ajuste<Webhook>('webhook', { url: null, activo: false, secreto: null });

/*
 * El último fallo al entregar (null si la última fue bien): sin él, un receptor
 * que contesta con una redirección o un error dejaba de recibir sin que nadie lo
 * supiera. Se enseña en Ajustes.
 */
export type FalloWebhook = { cuando: string; detalle: string } | null;
export const falloWebhook = () => ajuste<FalloWebhook>('webhook-fallo', null);
export async function guardarFalloWebhook(valor: FalloWebhook) {
	await db
		.insert(s.ajustes)
		.values({ clave: 'webhook-fallo', valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

/* El secreto de firma en claro, para firmar: el cifrado o, si es de antes, el que había. */
export function secretoWebhook(cfg: Webhook): string | null {
	if (cfg.secretoCifrado) {
		const r = descifrar(cfg.secretoCifrado, 'webhook');
		return r.ok ? (r.valores.secreto ?? null) : null;
	}
	return cfg.secreto;
}

/* Hasta dónde se ha enviado ya (marca de agua): el evento con (recibido, id) más
 * reciente que salió. El par evita duplicar o perder los que comparten recibido. */
export type WebhookPos = { recibido: string | null; id: string | null };

export const webhookPos = () => ajuste<WebhookPos>('webhook-pos', { recibido: null, id: null });

export async function guardarWebhookPos(pos: WebhookPos) {
	await db
		.insert(s.ajustes)
		.values({ clave: 'webhook-pos', valor: pos })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor: pos } });
}

export async function guardarWebhook(quien: string, valor: Webhook) {
	const previo = await webhook();
	await db.transaction(async (tx) => {
		await tx
			.insert(s.ajustes)
			.values({ clave: 'webhook', valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
		/* Al ACTIVARLO, el reloj empieza ahora: solo se envían los eventos nuevos,
		 * no se vuelca el histórico de golpe. */
		if (valor.activo && !previo.activo) {
			const pos: WebhookPos = { recibido: new Date().toISOString(), id: '' };
			await tx
				.insert(s.ajustes)
				.values({ clave: 'webhook-pos', valor: pos })
				.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor: pos } });
		}
		/* En la auditoría va la URL (es del propio cliente), pero del secreto solo si lo hay. */
		await tx.insert(s.auditoria).values({
			quien,
			accion: valor.activo ? 'event webhook enabled' : 'event webhook disabled',
			detalle: { url: valor.url, secreto: valor.secreto || valor.secretoCifrado ? 'yes' : 'no' }
		});
	});
}

/* Los eventos a partir de la marca de agua, en orden de llegada, para el webhook. */
export async function eventosParaWebhook(pos: WebhookPos, limite = 200) {
	const base = pos.recibido ? new Date(pos.recibido) : new Date(0);
	/* `id` es UUID: cuando aún no se ha enviado nada (id vacío/nulo) se usa el
	 * UUID cero como centinela, que es menor que cualquier id real. */
	const idBase = pos.id || '00000000-0000-0000-0000-000000000000';
	return db
		.select({ id: s.eventos.id, linea: s.eventos.linea, recibido: s.eventos.recibido })
		.from(s.eventos)
		.where(
			and(
				/* Lo de un escáner no sale por aquí: quien escucha lo tomaría por un ataque. */
				isNull(s.eventos.escaner),
				or(
					gt(s.eventos.recibido, base),
					and(eq(s.eventos.recibido, base), gt(s.eventos.id, idBase))
				)
			)
		)
		.orderBy(asc(s.eventos.recibido), asc(s.eventos.id))
		.limit(limite);
}

/*
 * Un evento y la visita entera a la que pertenece: todo lo que hizo el mismo
 * atacante en la misma conexión, en orden. Qué campo agrupa la visita y cómo
 * se llaman las cosas lo dice el manifiesto del módulo, no la consola: el
 * traductor de la vía de su trampa (el del módulo si ya no está).
 */
export async function visita(id: string) {
	const [fila] = await db.select().from(s.eventos).where(eq(s.eventos.id, id));
	if (!fila) return null;
	const e = conAlerta({
		...fila,
		credencial: !!fila.credencial && fila.credencial !== CREDENCIAL_CADUCADA
	});
	const h = honeycosas().find((x) => x.id === e.trampa.modulo);
	const [t] = await db
		.select({ via: s.trampas.via })
		.from(s.trampas)
		.where(and(eq(s.trampas.id, fila.trampa), eq(s.trampas.sensor, fila.sensor)));
	const m = h && traductorDeTrampa(h, t?.via);
	const campo = m?.sesion;
	const sesion = campo ? e.detalle?.[campo] : undefined;
	let eventosVisita = [e];
	if (typeof sesion === 'string') {
		try {
			const filas = await conTope(TOPE_BUSQUEDA_MS, (cx) =>
				cx
					.select(COLUMNAS)
					.from(s.eventos)
					.where(
						and(
							eq(s.eventos.sensor, fila.sensor),
							eq(s.eventos.trampa, fila.trampa),
							sql`${lineaJson(s.eventos.linea)} #>> ${`{detalle,${campo}}`}::text[] = ${sesion}`
						)
					)
					.orderBy(s.eventos.cuando)
					.limit(500)
			);
			eventosVisita = filas.map((f) => conAlerta(f));
		} catch (err) {
			/* Si la búsqueda agota el plazo, se conserva el evento solicitado. */
			if (!(err instanceof BusquedaLenta)) throw err;
		}
	}
	return {
		evento: e,
		geo: (await geoDe([e]))[e.origen.ip ?? ''] ?? null,
		visita: eventosVisita,
		campoSesion: campo ?? null,
		campoAccion: m?.accion.campo ?? null,
		etiquetas: { ...ETIQUETAS_COMUNES, ...(m?.etiquetas ?? {}) }
	};
}

/*
 * Lo que pone la consola en el detalle de cualquier baliza, venga del módulo que venga: el
 * equipo de una trampa repartida por Intune (balizas-rele.ts, equipoDeRuta).
 */
const ETIQUETAS_COMUNES: Record<string, string> = {
	equipo: 'Device (from the beacon address)'
};

/* Las etiquetas de cada módulo, para que la lista diga "Contraseña" y no "password". */
export function etiquetasModulos(): Record<
	string,
	{ etiquetas: Record<string, string>; accion: string; resumen: string[] | null }
> {
	return Object.fromEntries(
		honeycosas().flatMap((h) => {
			const t = traductorDeTrampa(h);
			return t
				? [
						[
							h.id,
							{
								etiquetas: { ...ETIQUETAS_COMUNES, ...(t.etiquetas ?? {}) },
								accion: t.accion.campo,
								resumen: t.resumen ?? null
							}
						]
					]
				: /* Sin traductor (las balizas de fichero y de nube): solo lo que pone la consola. */
					[[h.id, { etiquetas: { ...ETIQUETAS_COMUNES }, accion: '', resumen: null }]];
		})
	);
}

export async function trampa(id: string) {
	const [f] = await db.select().from(s.trampas).where(eq(s.trampas.id, id));
	return f ?? null;
}

/*
 * El entorno efectivo de una trampa y de dónde sale: el suyo si lo tiene, si no
 * el de su sensor (lib/entorno.ts). Un único sitio para la ficha de la trampa y
 * para el motor (la guarda y el filtrado de reglas por entorno). null si la
 * trampa ya no existe.
 */
export async function entornoDeTrampa(
	id: string
): Promise<{ propio: Entorno | null; sensor: Entorno | null; efectivo: Entorno | null } | null> {
	const [t] = await db
		.select({ entorno: s.trampas.entorno, sensor: s.trampas.sensor })
		.from(s.trampas)
		.where(eq(s.trampas.id, id));
	if (!t) return null;
	let sensor: Entorno | null = null;
	if (t.sensor) {
		const [sen] = await db
			.select({ entorno: s.sensores.entorno })
			.from(s.sensores)
			.where(eq(s.sensores.id, t.sensor));
		sensor = (sen?.entorno as Entorno | null) ?? null;
	}
	const propio = t.entorno as Entorno | null;
	return { propio, sensor, efectivo: entornoDe(propio, sensor) };
}

/*
 * Cambiar los ajustes de una trampa desplegada: el sensor rehace su
 * contenedor en la siguiente consulta. Dentro de la transacción que ya ha
 * vuelto a pasar el elector (alta.ts), si se le pasa.
 */
export async function modificarTrampa(
	quien: string,
	id: string,
	v: { nombre: string; parametros: Record<string, unknown> },
	bd?: Tx
) {
	const modificar = async (tx: Tx) => {
		await tx
			.update(s.trampas)
			.set({ ...v, donde: 'aplicando cambios…' })
			.where(eq(s.trampas.id, id));
		await tx.insert(s.auditoria).values({ quien, accion: 'decoy modified', detalle: { id, ...v } });
	};
	await (bd ? modificar(bd) : db.transaction(modificar));
}

/* Para pintar junto a cada evento de dónde viene su IP (solo las públicas). */
export async function geoDe(
	eventos: Evento[]
): Promise<Record<string, Geo & { tor: boolean; panel?: PanelAtaque; informe?: Informe }>> {
	const tor = await ipsTor();
	/* Si la IP aloja el panel de un agente de IA de ataque (paneles-ataque.ts): una pista. */
	/*
	 * Solo las IP que se conectaron de verdad: no las de una baliza (un empleado que abre
	 * el cebo) ni las escritas en una petición (C44).
	 */
	const paneles = panelesDe(
		eventos.flatMap((e) =>
			e.origen.ip && e.accion !== 'baliza' && conConexion(e) ? [e.origen.ip] : []
		)
	);
	const r: Record<string, Geo & { tor: boolean; panel?: PanelAtaque; informe?: Informe }> = {};
	for (const e of eventos) {
		const g = e.origen.ip ? geo(e.origen.ip) : null;
		const panel = e.origen.ip ? paneles.get(e.origen.ip) : undefined;
		/* Un informe público ata la IP a un agente de IA de ataque (agentes-ataque/listas.ts). */
		const informe = e.origen.ip ? informeDe(e.origen.ip) : null;
		if (g && e.origen.ip)
			r[e.origen.ip] = {
				...g,
				tor: tor.has(e.origen.ip),
				...(panel ? { panel } : {}),
				...(informe ? { informe } : {})
			};
	}
	return r;
}

export const DIAS_MAPA = 30;

/*
 * Orígenes: las IP públicas de los últimos 30 días, por país, por comunidad
 * autónoma (las españolas) y por organización. Cada país y cada comunidad
 * llevan sus IP con más eventos, para verlas al pinchar en el mapa. Las
 * internas no salen: no tienen sitio en un mapa, y para ellas está el mapa de
 * trampas por sensor.
 */
export const IPS_POR_ZONA = 30;

type IpDeZona = { ip: string; eventos: number; organizacion: string | null; ultimo: string };
type Zona<K extends string> = { [k in K]: string } & {
	eventos: number;
	ips: number;
	top: IpDeZona[];
};

export async function mapaDeOrigenes() {
	const filas = await db
		.select({
			ip: s.eventos.ip,
			n: sql<number>`count(*)::int`,
			ultimo: sql<string>`max(${s.eventos.cuando})`
		})
		.from(s.eventos)
		.where(
			and(gte(s.eventos.cuando, new Date(Date.now() - DIAS_MAPA * DIA)), isNull(s.eventos.escaner))
		)
		.groupBy(s.eventos.ip);
	const paises = new Map<string, Zona<'pais'>>();
	const regiones = new Map<string, Zona<'region'>>();
	const orgs = new Map<
		string,
		{ organizacion: string; asn: number | null; eventos: number; ips: number }
	>();
	const sumar = <Z extends { eventos: number; ips: number; top: IpDeZona[] }>(
		m: Map<string, Z>,
		clave: string,
		nueva: () => Z,
		ip: IpDeZona
	) => {
		const z = m.get(clave) ?? nueva();
		z.eventos += ip.eventos;
		z.ips++;
		z.top.push(ip);
		m.set(clave, z);
	};
	let publicas = 0;
	for (const f of filas) {
		const g = geo(f.ip);
		if (!g || !f.ip) continue;
		publicas++;
		const ip: IpDeZona = {
			ip: f.ip,
			eventos: f.n,
			organizacion: g.organizacion,
			ultimo: new Date(f.ultimo).toISOString()
		};
		if (g.pais) sumar(paises, g.pais, () => ({ pais: g.pais!, eventos: 0, ips: 0, top: [] }), ip);
		if (g.region)
			sumar(regiones, g.region, () => ({ region: g.region!, eventos: 0, ips: 0, top: [] }), ip);
		if (g.organizacion) {
			const o = orgs.get(g.organizacion) ?? {
				organizacion: g.organizacion,
				asn: g.asn,
				eventos: 0,
				ips: 0
			};
			o.eventos += f.n;
			o.ips++;
			orgs.set(g.organizacion, o);
		}
	}
	const orden = <T extends { eventos: number }>(m: Map<string, T>) =>
		[...m.values()].sort((a, b) => b.eventos - a.eventos);
	const recortar = <T extends { top: IpDeZona[] }>(z: T) => ({
		...z,
		top: z.top.sort((a, b) => b.eventos - a.eventos).slice(0, IPS_POR_ZONA)
	});
	return {
		dias: DIAS_MAPA,
		ipsPublicas: publicas,
		paises: orden(paises).map(recortar),
		regiones: orden(regiones).map(recortar),
		organizaciones: orden(orgs).slice(0, 6)
	};
}

/*
 * El mapa de Inicio agrupa por IP los eventos de 30 días y busca la geo de cada una:
 * con 128 000 eventos al día, varios segundos por carga. No tiene que estar al
 * segundo: se recalcula en segundo plano cada 5 minutos como mucho.
 */
const mapaInicio = calculoEnFondo(
	'mapa-origenes',
	5 * 60_000,
	mapaDeOrigenes,
	null as unknown as Awaited<ReturnType<typeof mapaDeOrigenes>>
);

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Estadísticas de uso anónimas de Community: el embudo medido (Kino, 2026-11-28,
 * docs/diseno/estadisticas-uso.md).
 *
 * Una vez al día, un nodo Community cuenta al panel hasta dónde ha llegado: instalado,
 * primera trampa, registro gratis, segunda sede (un segundo sensor) y primera
 * integración (el webhook de eventos, o una salida o conexión de nube si las hubiera),
 * cada paso con el día en que se alcanzó. Con eso y la fecha del último aviso el panel
 * pinta el embudo y cuántos nodos siguen vivos.
 *
 * Qué va, y nada más (lo dice Ajustes → Usage statistics, con el JSON exacto):
 *   - un identificador ALEATORIO de esta instalación (randomUUID la primera vez), que no
 *     sale de nada del cliente: ni del nodo, ni del nombre, ni de una IP, ni del token
 *     del registro, así que no se puede cruzar con los leads;
 *   - la versión y la edición;
 *   - los pasos alcanzados con su día (AAAA-MM-DD, sin hora).
 * Ni nombres, ni dominios, ni IP, ni eventos, ni contadores de ataques.
 *
 * Solo en Community y sin panel que lo gestione: en Cloud no sale nada nuevo. Encendido
 * por defecto; se apaga en Ajustes (lo guarda `ajustes.estadisticas-uso`) o al instalar
 * con ESTADISTICAS_USO=no en el .env, que gana sobre la consola.
 *
 * Best-effort: sin red o con cualquier fallo no lanza, no avisa y no cambia nada; lo
 * intenta otra vez en la siguiente vuelta. Sale con fetch, como todo lo de la consola:
 * por el proxy de salida del nodo (NODE_USE_ENV_PROXY) y fiándose de su CA.
 */
import { randomUUID } from 'node:crypto';
import { asc, eq, sql } from 'drizzle-orm';
import { env } from '#lib/server/entorno.ts';
import { gestionadoPorPanel, urlPanelValida } from './canal';
import { centralDelNodo } from './central-url';
import { auditar, cabecera } from './consultas';
import { db, schema as s } from './db';
import { esCommunity } from './edicion';

const CLAVE = 'estadisticas-uso';
const PANEL = centralDelNodo();
/* Una vez al día: lo que se mire antes de 20 horas desde el último aviso no sale. */
const CADA_ENVIO_MS = 20 * 3600_000;
const ESPERA_MS = 10_000;

/* Los pasos del embudo, en orden. Los nombres son los del contrato con el panel. */
export const PASOS = ['instalado', 'trampa', 'registro', 'sede', 'integracion'] as const;
export type Paso = (typeof PASOS)[number];
export type Pasos = Partial<Record<Paso, string>>;

/* Lo que se manda, tal cual. */
export type AvisoEstadisticas = {
	instalacion: string;
	version: string;
	edicion: 'community';
	pasos: Pasos;
};

/* Lo que guarda el nodo. `activo` es lo que se eligió en la consola (por defecto, sí). */
type Guardado = {
	instalacion: string;
	activo: boolean;
	pasos: Pasos;
	enviado: string | null;
	cambiado: string | null;
};

export type EstadoEstadisticas = {
	/* Esta consola manda estadísticas (Community sin panel). Si no, Ajustes no enseña nada. */
	disponible: boolean;
	/* ESTADISTICAS_USO=no en el .env: apagado, y la consola no puede encenderlo. */
	apagadoEnEnv: boolean;
	activo: boolean;
	enviado: string | null;
	/* Lo que saldría ahora, para enseñarlo entero. */
	aviso: AvisoEstadisticas;
};

const NO = new Set(['no', 'off', '0', 'false']);
export const apagadoEnEnv = (e: Record<string, string | undefined> = env) =>
	NO.has((e.ESTADISTICAS_USO ?? '').trim().toLowerCase());

export const disponible = async () => esCommunity() && !(await gestionadoPorPanel());

const dia = (d: Date | string | number) => new Date(d).toISOString().slice(0, 10);

/* El más antiguo de dos días (AAAA-MM-DD se ordena como texto). */
const antes = (a: string | undefined, b: string | undefined) =>
	a && b ? (a < b ? a : b) : (a ?? b);

const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,6}(-[0-9A-Za-z.-]{1,32})?$/;
export const versionValida = (v: string) => (VERSION.test(v) ? v : '0.0.0');

async function guardado(): Promise<Guardado> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	const g = f?.valor as Partial<Guardado> | undefined;
	if (g && typeof g.instalacion === 'string') {
		return {
			instalacion: g.instalacion,
			activo: g.activo !== false,
			pasos: g.pasos && typeof g.pasos === 'object' ? g.pasos : {},
			enviado: g.enviado ?? null,
			cambiado: g.cambiado ?? null
		};
	}
	/* La primera vez: el identificador nace aquí, aleatorio y sin nada del nodo. */
	const nuevo: Guardado = {
		instalacion: randomUUID(),
		activo: true,
		pasos: {},
		enviado: null,
		cambiado: null
	};
	/* Si otra vuelta lo creó a la vez, se queda el suyo. */
	await db.insert(s.ajustes).values({ clave: CLAVE, valor: nuevo }).onConflictDoNothing();
	const [otra] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	return (otra?.valor as Guardado | undefined) ?? nuevo;
}

async function escribir(valor: Guardado) {
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

/*
 * Los pasos que se ven ahora en la base, con su día. Instalado: el sensor local, que nace
 * con la instalación (si no, hoy). Segunda sede: el segundo sensor. La integración no
 * tiene fecha en la base: cuenta el día en que se vio por primera vez.
 */
export async function pasosObservados(ahora = Date.now()): Promise<Pasos> {
	const p: Pasos = {};
	const sensores = await db
		.select({ creado: s.sensores.creado })
		.from(s.sensores)
		.orderBy(asc(s.sensores.creado))
		.limit(2);
	p.instalado = dia(sensores[0]?.creado ?? ahora);
	if (sensores[1]) p.sede = dia(sensores[1].creado);
	const [t] = await db
		.select({ creado: sql<Date | string | null>`min(${s.trampas.creado})` })
		.from(s.trampas);
	if (t?.creado) p.trampa = dia(t.creado);
	const [r] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'registro'));
	const activado = (r?.valor as { activado?: unknown } | undefined)?.activado;
	if (typeof activado === 'string' && !Number.isNaN(Date.parse(activado)))
		p.registro = dia(activado);
	const [w] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'webhook'));
	const wh = w?.valor as { url?: unknown; activo?: unknown } | undefined;
	const [{ salidas }] = await db
		.select({ salidas: sql<number>`count(*)::int` })
		.from(s.salidas)
		.where(eq(s.salidas.activa, true));
	const [{ nubes }] = await db
		.select({ nubes: sql<number>`count(*)::int` })
		.from(s.destinos)
		.where(sql`${s.destinos.conexion} is not null or ${s.destinos.conexionIntune} is not null`);
	if ((wh?.activo === true && typeof wh.url === 'string' && wh.url) || salidas > 0 || nubes > 0)
		p.integracion = dia(ahora);
	return p;
}

/* Lo guardado más lo observado: un paso alcanzado no se pierde, y se queda el día más antiguo. */
export function juntarPasos(guardados: Pasos, vistos: Pasos, hoy: string): Pasos {
	const r: Pasos = {};
	for (const k of PASOS) {
		const d = antes(guardados[k], vistos[k]);
		/* Un día del futuro (reloj mal puesto) no se manda: el panel lo rechazaría. */
		if (d && /^\d{4}-\d{2}-\d{2}$/.test(d) && d <= hoy) r[k] = d;
	}
	return r;
}

async function preparar(ahora: number) {
	const g = await guardado();
	const pasos = juntarPasos(g.pasos, await pasosObservados(ahora), dia(ahora));
	const aviso: AvisoEstadisticas = {
		instalacion: g.instalacion,
		version: versionValida((await cabecera()).cliente.version),
		edicion: 'community',
		pasos
	};
	return { g, aviso };
}

export async function estadoEstadisticas(ahora = Date.now()): Promise<EstadoEstadisticas | null> {
	if (!(await disponible())) return null;
	const { g, aviso } = await preparar(ahora);
	const porEnv = apagadoEnEnv();
	return {
		disponible: true,
		apagadoEnEnv: porEnv,
		activo: g.activo && !porEnv,
		enviado: g.enviado,
		aviso
	};
}

export async function guardarEstadisticas(quien: string, activo: boolean) {
	const g = await guardado();
	await escribir({ ...g, activo, cambiado: new Date().toISOString() });
	await auditar(quien, activo ? 'usage statistics turned on' : 'usage statistics turned off', {});
}

export type Envio = 'apagado' | 'no-toca' | 'enviado' | 'sin-conexion' | 'rechazado';

/*
 * Manda el aviso si toca (una vez al día). Nunca lanza: lo que falle se queda como está y
 * se intenta en la siguiente vuelta. Los pasos alcanzados se guardan aunque no salga nada,
 * para que un paso no se pierda si la integración se quita antes del próximo envío.
 */
export async function enviarEstadisticas(ahora = Date.now(), forzar = false): Promise<Envio> {
	try {
		if (!(await disponible())) return 'apagado';
		if (apagadoEnEnv()) return 'apagado';
		const { g, aviso } = await preparar(ahora);
		if (JSON.stringify(aviso.pasos) !== JSON.stringify(g.pasos))
			await escribir({ ...g, pasos: aviso.pasos });
		if (!g.activo) return 'apagado';
		if (!forzar && g.enviado && ahora - Date.parse(g.enviado) < CADA_ENVIO_MS) return 'no-toca';
		if (!urlPanelValida(PANEL)) return 'sin-conexion';
		const res = await fetch(`${PANEL}/api/registro/embudo`, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(aviso),
			signal: AbortSignal.timeout(ESPERA_MS)
		});
		if (!res.ok) return res.status === 429 ? 'no-toca' : 'rechazado';
		/* Se relee: quien lo apagó mientras salía no se pisa. */
		const actual = await guardado();
		await escribir({ ...actual, pasos: aviso.pasos, enviado: new Date(ahora).toISOString() });
		return 'enviado';
	} catch {
		return 'sin-conexion';
	}
}

/* Cada cuánto se mira si toca (hooks.server.ts), y la primera vez tras arrancar. */
export const CADA_MIRAR_MS = 6 * 3600_000;
export const PRIMERA_MS = 2 * 60_000;

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * MCP guiado (pendientes: «MCP de control (6)», segunda casilla): herramientas
 * que proponen y no cambian nada. En las dos ediciones, como el resto de la API.
 *
 * - validarCobertura (validate_coverage): lo que hay puesto frente a lo que se
 *   ha tocado en los últimos N días, y los huecos concretos que salen de ahí.
 * - proponerTrampas (propose_artifact): qué módulos del catálogo encajan, con
 *   el porqué. No es un criterio nuevo: es el sondeo del alta («¿dónde?» y
 *   «What you can deploy here», alta.sondeoDeDestinos), con la suscripción y la
 *   licencia (catalogoConSuscripcion) y los nombres del dominio del cliente
 *   (propuestasDeAlta), ordenado por lo que pidió el agente.
 * - armarBorrador (draft_deployment): un borrador de despliegue validado con
 *   las mismas comprobaciones del formulario de alta (alta-consola.ts) y lo
 *   que diría el elector al guardar (alta.simularAlta). No escribe nada.
 *
 * Lo que devuelve lo escribe la consola: nombres de módulos, destinos y
 * cuentas. Ningún texto del atacante sale por aquí.
 */
import { and, eq, gte, isNull, sql } from 'drizzle-orm';
import { puertosPublicados, validarParametros, viaDe } from '@sugardaddy/contrato';
import type { CargaContenedor, Honeycosa } from '@sugardaddy/contrato';
import { entornoDe, type Entorno } from '#lib/entorno.ts';
import { db, schema as s } from '../db';
import type { PiezaPeticion } from '../db/schema';
import {
	direccionEnUso,
	enSuDireccion,
	simularAlta,
	sondeoDeDestinos,
	type RepartoDirecciones
} from '../alta';
import { comprobarPedido, moduloParaAlta } from '../alta-consola';
import { coincidencias, entenderObjetivo, serviciosDePuertos } from './objetivo';
import { catalogoConSuscripcion, honeycosas } from '../catalogo';
import { trampasConPuertos } from '../destinos';
import { propuestasDeAlta } from '../identidad';
import { listaSensores, listaTrampas } from './recursos';

const ENTORNO_API: Record<Entorno, string> = {
	dentro: 'internal',
	'perimetro-web': 'internet_facing',
	aislada: 'isolated'
};
const entornoApi = (e: Entorno | null | undefined) => (e ? ENTORNO_API[e] : 'unset');

/* ---------- validate_coverage ---------- */

export const DIAS_COBERTURA = { defecto: 30, max: 90 } as const;
/* Una trampa sin ninguna señal a los dos días de ponerla merece una mirada. */
const DIAS_SIN_SENAL = 2;
const MAX_LISTA = 25;

type Hueco = {
	code: string;
	severity: 'high' | 'medium' | 'low';
	title: string;
	detail: string;
	suggestion: string;
	environment?: string;
	sensor?: { id: string; name: string };
	module?: string;
	decoys?: { id: string; name: string }[];
};

/*
 * Lo tocado en la ventana, por trampa: eventos de verdad (ni los de «Probar» ni
 * los de un escáner conocido, como el motor de incidentes) con cuántos
 * orígenes distintos. Las IP no salen de aquí: solo cuentan.
 */
async function tocadas(desde: Date) {
	return db
		.select({
			trampa: s.eventos.trampa,
			modulo: s.eventos.modulo,
			sensor: s.eventos.sensor,
			eventos: sql<number>`count(*)::int`,
			origenes: sql<number>`count(distinct ${s.eventos.ip})::int`,
			ultimo: sql<string>`max(${s.eventos.cuando})`
		})
		.from(s.eventos)
		.where(
			and(gte(s.eventos.cuando, desde), eq(s.eventos.prueba, false), isNull(s.eventos.escaner))
		)
		.groupBy(s.eventos.trampa, s.eventos.modulo, s.eventos.sensor);
}

export async function validarCobertura(dias: number = DIAS_COBERTURA.defecto, ahora = new Date()) {
	const n = Math.min(Math.max(Math.trunc(dias) || DIAS_COBERTURA.defecto, 1), DIAS_COBERTURA.max);
	const desde = new Date(ahora.getTime() - n * 86_400_000);
	const catalogo = new Map(honeycosas().map((h) => [h.id, h]));
	const [sensores, trampas, filas, puertosPorDestino, alertas] = await Promise.all([
		listaSensores(),
		listaTrampas(),
		tocadas(desde),
		trampasConPuertos(catalogo),
		db
			.select({ trampas: s.incidentesAbiertos.trampas, severidad: s.incidentesAbiertos.severidad })
			.from(s.incidentesAbiertos)
			.where(gte(s.incidentesAbiertos.actividad, desde))
	]);
	const vivos = sensores.filter((x) => x.status !== 'retired');
	const sensorPorId = new Map(sensores.map((x) => [x.id, x]));
	const trampaPorId = new Map(trampas.map((t) => [t.id, t]));
	const puertosDe = new Map(
		[...puertosPorDestino.values()]
			.flat()
			.map((t) => [t.id, t.puertos.map((p) => `${p.puerto}/${p.protocolo}`)])
	);
	/* El entorno de un evento: el de su trampa si sigue puesta; si no, el de su sensor. */
	const entornoDeFila = (f: { trampa: string; sensor: string }) =>
		trampaPorId.get(f.trampa)?.environment ?? sensorPorId.get(f.sensor)?.environment ?? 'unset';

	/* Qué servicio se tocó, dónde y contra qué puertos. */
	const servicios = new Map<
		string,
		{
			module: string;
			module_name: string;
			environment: string;
			events: number;
			sources: number;
			last_seen: string;
			ports: Set<string>;
			decoys: Map<string, string>;
		}
	>();
	for (const f of filas) {
		const entorno = entornoDeFila(f);
		const clave = `${f.modulo} ${entorno}`;
		const x = servicios.get(clave) ?? {
			module: f.modulo,
			module_name: catalogo.get(f.modulo)?.nombre ?? f.modulo,
			environment: entorno,
			events: 0,
			sources: 0,
			last_seen: f.ultimo,
			ports: new Set<string>(),
			decoys: new Map<string, string>()
		};
		x.events += f.eventos;
		/* Por trampa: un mismo origen en dos trampas cuenta dos veces. Es un orden de magnitud. */
		x.sources += f.origenes;
		if (new Date(f.ultimo) > new Date(x.last_seen)) x.last_seen = f.ultimo;
		for (const p of puertosDe.get(f.trampa) ?? []) x.ports.add(p);
		x.decoys.set(f.trampa, trampaPorId.get(f.trampa)?.name ?? f.trampa);
		servicios.set(clave, x);
	}

	/* Por entorno: sensores, trampas, verificadas, eventos y alertas. */
	const entornos = new Map<
		string,
		{ sensors: number; decoys: number; verified: number; events: number; alerts: number }
	>();
	const en = (e: string) => {
		const x = entornos.get(e) ?? { sensors: 0, decoys: 0, verified: 0, events: 0, alerts: 0 };
		entornos.set(e, x);
		return x;
	};
	for (const x of vivos) en(x.environment).sensors++;
	for (const t of trampas) {
		en(t.environment).decoys++;
		if (t.verified) en(t.environment).verified++;
	}
	for (const f of filas) en(entornoDeFila(f)).events += f.eventos;
	for (const a of alertas)
		for (const e of new Set(a.trampas.map((id) => trampaPorId.get(id)?.environment ?? 'unset')))
			en(e).alerts++;

	const huecos: Hueco[] = [];
	const sensorCorto = (x: { id: string; name: string }) => ({ id: x.id, name: x.name });

	if (!vivos.some((x) => x.environment === 'internal'))
		huecos.push({
			code: 'no_internal_sensor',
			severity: 'high',
			title: 'No sensor inside the network',
			detail:
				'Every sensor is internet-facing, isolated or has no environment set. Lateral movement inside the network would not touch any decoy.',
			suggestion:
				'Install a sensor on an internal network segment, or set the environment of an internal sensor to Internal.'
		});
	for (const x of vivos.filter((x) => x.environment === 'unset'))
		huecos.push({
			code: 'sensor_environment_unset',
			severity: 'low',
			title: 'Sensor without an environment',
			detail: `Sensor ${x.name} has no environment set, so coverage and response cannot tell whether its decoys are internal or internet-facing.`,
			suggestion: 'Set its environment in Sensors.',
			sensor: sensorCorto(x)
		});
	for (const x of vivos.filter((x) => x.status !== 'online' && x.decoys > 0))
		huecos.push({
			code: 'sensor_not_online',
			severity: x.status === 'offline' ? 'high' : 'medium',
			title: x.status === 'offline' ? 'Sensor offline' : 'Sensor degraded',
			detail: `Sensor ${x.name} is ${x.status} and carries ${x.decoys} decoy${x.decoys === 1 ? '' : 's'}: they may not raise alerts.`,
			suggestion: 'Check the sensor health (sensor_health) before adding anything there.',
			environment: x.environment,
			sensor: sensorCorto(x)
		});
	for (const x of vivos.filter((x) => x.decoys === 0))
		huecos.push({
			code: 'sensor_without_decoys',
			severity: 'medium',
			title: 'Sensor without decoys',
			detail: `Sensor ${x.name} (${x.environment}) has no decoys, so nothing there can be touched.`,
			suggestion: 'Use propose_artifact with this sensor_id.',
			environment: x.environment,
			sensor: sensorCorto(x)
		});
	const viejas = trampas.filter(
		(t) =>
			!t.verified &&
			t.status !== 'paused' &&
			t.created_at &&
			ahora.getTime() - new Date(t.created_at).getTime() > DIAS_SIN_SENAL * 86_400_000
	);
	if (viejas.length)
		huecos.push({
			code: 'decoys_never_signalled',
			severity: 'medium',
			title: 'Decoys that have never delivered an event',
			detail: `${viejas.length} decoy${viejas.length === 1 ? ' has' : 's have'} been deployed for more than ${DIAS_SIN_SENAL} days without delivering a single real event, so nobody knows whether they would raise an alert.`,
			suggestion: 'Test them from the console (Test) or review their status.',
			decoys: viejas.slice(0, MAX_LISTA).map((t) => ({ id: t.id, name: t.name }))
		});
	const tocadasMal = [...new Set(filas.map((f) => f.trampa))]
		.map((id) => trampaPorId.get(id))
		.filter((t) => t && ['degraded', 'offline', 'paused', 'removing'].includes(t.status));
	if (tocadasMal.length)
		huecos.push({
			code: 'attacked_decoys_unhealthy',
			severity: 'high',
			title: 'Decoys under attack that are not healthy now',
			detail: `${tocadasMal.length} decoy${tocadasMal.length === 1 ? ' was' : 's were'} touched in the last ${n} days and ${tocadasMal.length === 1 ? 'is' : 'are'} now degraded, offline or paused.`,
			suggestion: 'Fix or redeploy them before adding new ones.',
			decoys: tocadasMal.slice(0, MAX_LISTA).map((t) => ({ id: t!.id, name: t!.name }))
		});

	/* Un servicio tocado: ¿lo tienen los sensores internos? */
	const internos = vivos.filter((x) => x.environment === 'internal');
	const moduloEnSensor = new Set(trampas.map((t) => `${t.module} ${t.sensor.id}`));
	const tocadosPorModulo = new Map<string, Set<string>>();
	for (const x of servicios.values())
		tocadosPorModulo.set(
			x.module,
			(tocadosPorModulo.get(x.module) ?? new Set()).add(x.environment)
		);
	for (const [modulo, dondeSi] of tocadosPorModulo) {
		const sinEl = internos.filter((x) => !moduloEnSensor.has(`${modulo} ${x.id}`));
		if (!sinEl.length) continue;
		const nombre = catalogo.get(modulo)?.nombre ?? modulo;
		const dentro = dondeSi.has('internal');
		huecos.push({
			code: dentro ? 'internal_activity_not_replicated' : 'attacked_service_not_inside',
			severity: dentro ? 'high' : 'medium',
			title: dentro
				? `${nombre} was touched inside the network`
				: `${nombre} was attacked, but there is none inside the network`,
			detail: dentro
				? `A ${nombre} decoy on an internal sensor received activity in the last ${n} days. ${sinEl.length} other internal sensor${sinEl.length === 1 ? ' has' : 's have'} no ${nombre} decoy.`
				: `Attackers went for ${nombre} (${[...dondeSi].join(', ')}) in the last ${n} days. No internal sensor has one, so the same technique used from inside would go unnoticed.`,
			suggestion: `Use propose_artifact with the goal "${nombre}" on: ${sinEl
				.slice(0, 5)
				.map((x) => x.id)
				.join(', ')}.`,
			module: modulo,
			sensor: sensorCorto(sinEl[0])
		});
	}
	for (const x of vivos.filter(
		(x) => x.environment === 'internet_facing' && x.status === 'online' && x.decoys > 0
	))
		if (!filas.some((f) => f.sensor === x.id))
			huecos.push({
				code: 'internet_facing_silent',
				severity: 'medium',
				title: 'Internet-facing sensor with no events',
				detail: `Sensor ${x.name} is internet-facing but its decoys received no event in ${n} days. Internet-facing decoys are normally scanned within hours: their ports may not be reachable.`,
				suggestion:
					'Check the firewall or cloud security group in front of it (Targets → the target → Firewall).',
				environment: x.environment,
				sensor: sensorCorto(x)
			});

	const orden = { high: 0, medium: 1, low: 2 } as const;
	return {
		window_days: n,
		since: desde.toISOString(),
		generated_at: ahora.toISOString(),
		by_environment: Object.fromEntries(entornos),
		services_touched: [...servicios.values()]
			.sort((a, b) => b.events - a.events)
			.map((x) => ({
				module: x.module,
				module_name: x.module_name,
				environment: x.environment,
				events: x.events,
				sources: x.sources,
				last_seen: new Date(x.last_seen).toISOString(),
				ports: [...x.ports].sort(),
				decoys: [...x.decoys].map(([id, name]) => ({ id, name }))
			})),
		gaps: huecos.sort((a, b) => orden[a.severity] - orden[b.severity])
	};
}

/* ---------- propose_artifact ---------- */

export const MAX_PROPUESTAS = 20;

/*
 * Para qué entorno está pensado cada módulo, según las plantillas del catálogo:
 * las de «Internet-facing sensor» van de cara a internet y las demás dentro. Es
 * lo único escrito en el catálogo sobre el entorno; un módulo sin plantilla no
 * suma ni resta.
 */
function entornosDePlantillas() {
	/* Las plantillas son de Sugardaddy Cloud: en Community no hay ninguna. */
	return new Map<string, { entorno: 'internet_facing' | 'internal'; plantilla: string }[]>();
}

export type FiltroPropuesta = {
	objetivo?: string;
	sensor?: string;
	destino?: string;
	limite?: number;
};

export async function proponerTrampas(f: FiltroPropuesta) {
	const limite = Math.min(Math.max(Math.trunc(f.limite ?? 5) || 5, 1), MAX_PROPUESTAS);
	/* Lo que se entiende del objetivo: raíces, conceptos y sinónimos (objetivo.ts). */
	const objetivo = entenderObjetivo(f.objetivo ?? '');
	const modulos = (await catalogoConSuscripcion()).filter((m) => m.disponible && m.vias.length);
	const sondear = await sondeoDeDestinos();
	const plantillas = entornosDePlantillas();
	/* Lo ya puesto, por destino (el suyo o el de su sensor), y lo tocado en 30 días. */
	const puestas = await db
		.select({
			modulo: s.trampas.modulo,
			destino: sql<
				string | null
			>`coalesce("trampas"."destino", (select d.id from ${s.destinos} d where d.sensor = "trampas"."sensor"))`
		})
		.from(s.trampas);
	const enDestino = new Set(puestas.map((p) => `${p.modulo} ${p.destino}`));
	const enNodo = new Map<string, number>();
	for (const p of puestas) enNodo.set(p.modulo, (enNodo.get(p.modulo) ?? 0) + 1);
	const atacados = new Set(
		(await tocadas(new Date(Date.now() - 30 * 86_400_000))).map((x) => x.modulo)
	);

	type Candidata = {
		puntos: number;
		m: (typeof modulos)[number];
		d: ReturnType<typeof sondear>[number];
		razones: string[];
		coincide: string[];
	};
	const candidatas: Candidata[] = [];
	const descartadas: { module: string; target: string; reason: string }[] = [];
	for (const m of modulos) {
		/* Con los puertos de serie de cada vía de contenedor, por el nombre de su servicio. */
		const servicios = serviciosDePuertos(
			m.vias.filter((v) => v.ejecutor === 'contenedor@1').flatMap((v) => puertosCon(m, v.id, {}))
		);
		const { claves: coincide, enNombre } = coincidencias(objetivo, {
			nombre: `${m.id} ${m.nombre}`,
			resto: [
				m.descripcion,
				m.ficha?.detecta ?? '',
				m.ficha?.donde ?? '',
				...(plantillas.get(m.id) ?? []).map((p) => p.plantilla),
				...servicios
			].join(' ')
		});
		/* Con objetivo, solo lo que tiene algo que ver con él. */
		if (objetivo.buscados.length && !coincide.length) continue;
		let mejor: Candidata | null = null;
		for (const d of sondear(m)) {
			if (f.destino && d.id !== f.destino) continue;
			if (f.sensor && d.sensorId !== f.sensor) continue;
			if (!d.elegida || d.bloqueo) {
				if (f.destino || f.sensor)
					descartadas.push({
						module: m.id,
						target: d.id,
						reason: d.bloqueo ?? d.motivo?.texto ?? 'It does not fit this target.'
					});
				continue;
			}
			if (enDestino.has(`${m.id} ${d.id}`)) {
				if (f.destino || f.sensor)
					descartadas.push({
						module: m.id,
						target: d.id,
						reason: 'There is already one on this target.'
					});
				continue;
			}
			const entorno = entornoApi(d.entorno);
			const razones: string[] = [];
			let puntos = 0;
			if (coincide.length) {
				/* Por concepto; más si está en su nombre (una «MongoDB» para «databases»). */
				puntos += 3 * coincide.length + 2 * enNombre;
				razones.push(`Matches the goal: ${coincide.join(', ')}.`);
			}
			const suyas = plantillas.get(m.id) ?? [];
			const encaja = suyas.find((p) => p.entorno === entorno);
			if (encaja) {
				puntos += 2;
				razones.push(`Recommended for ${entorno} sensors (template "${encaja.plantilla}").`);
			} else if (suyas.length && entorno !== 'unset') {
				puntos -= 1;
				razones.push(
					`Usually deployed on ${suyas[0].entorno} sensors, and this one is ${entorno}.`
				);
			}
			if (atacados.has(m.id)) {
				puntos += 2;
				razones.push('Attackers touched this kind of decoy in the last 30 days on this node.');
			}
			if (!enNodo.has(m.id)) {
				puntos += 1;
				razones.push('There is none on this node yet.');
			}
			if (!d.elegida.avisos.length) puntos += 1;
			razones.push(`Fits this target: ${d.elegida.nombre}, checked with its default settings.`);
			if (!mejor || puntos > mejor.puntos) mejor = { puntos, m, d, razones, coincide };
		}
		if (mejor) candidatas.push(mejor);
	}
	candidatas.sort((a, b) => b.puntos - a.puntos || a.m.nombre.localeCompare(b.m.nombre));
	const elegidas = candidatas.slice(0, limite);
	const sensores = new Map((await listaSensores()).map((x) => [x.id, x]));
	return {
		/* Las palabras con que se buscó, no el texto del agente: así se ve qué se entendió. */
		goal_keywords: objetivo.palabras,
		goal_concepts: objetivo.buscados.map((b) => b.clave),
		proposals: await Promise.all(
			elegidas.map(async (c) => {
				/* Lo que propone el alta (al azar y con el dominio del cliente), listo para draft_deployment. */
				const sugeridos = await propuestasDeAlta(c.m, c.d.id);
				return {
					module: c.m.id,
					module_name: c.m.nombre,
					description: c.m.descripcion,
					detects: c.m.ficha?.detecta ?? null,
					target: { id: c.d.id, name: c.d.nombre },
					sensor: c.d.sensorId
						? { id: c.d.sensorId, name: sensores.get(c.d.sensorId)?.name ?? c.d.sensorId }
						: null,
					environment: entornoApi(c.d.entorno),
					method: {
						id: c.d.elegida!.via,
						name: c.d.elegida!.nombre,
						executor: c.d.elegida!.ejecutor
					},
					/* Con los ajustes de serie y los sugeridos: en el sondeo ya no chocan con nada del destino. */
					ports: puertosCon(c.m, c.d.elegida!.via, sugeridos),
					/* Una vía a mano no entra en una petición: se pone desde Honeypots (comprobarPiezas). */
					requestable: c.d.elegida!.ejecutor === 'contenedor@1',
					warnings: c.d.elegida!.avisos.map((a) => a.texto),
					score: c.puntos,
					reasons: c.razones,
					suggested_parameters: sugeridos
				};
			})
		),
		not_fitting: descartadas.slice(0, MAX_LISTA),
		more: Math.max(candidatas.length - elegidas.length, 0)
	};
}

/* Los puertos con que saldría con estos ajustes (más los de serie); vacío si no publica ninguno. */
export function puertosCon(h: Honeycosa, via: string, ajustes: Record<string, unknown>): string[] {
	const v = viaDe(h, via);
	const p = validarParametros(h.parametros, ajustes);
	if (v?.ejecutor !== 'contenedor@1' || !p.ok) return [];
	return puertosPublicados(v.carga as CargaContenedor, p.valor).map(
		(x) => `${x.puerto}/${x.protocolo}`
	);
}

/* ---------- draft_deployment ---------- */

export const MAX_PIEZAS_BORRADOR = 10;
export const MAX_VALOR = 16_000;
const LARGO_NOMBRE = 100;
/* Como en el nombre de un destino: ni controles ni caracteres de formato (dirección, ancho cero). */
const RAROS = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

/* Lo que manda el agente por cada trampa del borrador (ya con la forma que exige el MCP). */
export type PiezaPedida = {
	module: string;
	target_id?: string;
	sensor_id?: string;
	name: string;
	id?: string;
	method?: string;
	listen_address?: string;
	parameters?: Record<string, string | number | boolean>;
};

export type PiezaBorrador = PiezaPeticion & {
	module_name: string;
	target_name: string;
	sensor: string | null;
	method_name: string;
	executor: string;
	ports: string[];
	warnings: string[];
	/* Los ajustes con que saldría de verdad: lo pedido más los de serie del módulo. */
	efectivos: Record<string, unknown>;
};

export type ResultadoBorrador =
	| { ok: true; piezas: PiezaBorrador[] }
	| { ok: false; errores: { item: number; errors: string[] }[]; piezas: PiezaBorrador[] };

/* El destino de una pieza: el que diga, o el del sensor que diga. */
async function destinoPedido(p: { target_id?: string; sensor_id?: string }) {
	if (p.target_id) return p.target_id;
	if (!p.sensor_id) return null;
	const [d] = await db
		.select({ id: s.destinos.id })
		.from(s.destinos)
		.where(eq(s.destinos.sensor, p.sensor_id));
	return d?.id ?? null;
}

/*
 * Una pieza ya en la forma que guarda una petición: todo texto, como llega un
 * formulario, y con lo que el alta propone (nombres al azar o del dominio)
 * en lo que el agente no dijo. Lo que no viene no se inventa más allá de eso.
 */
export async function aPieza(p: PiezaPedida): Promise<PiezaPeticion | { error: string }> {
	const destino = await destinoPedido(p);
	if (!destino)
		return {
			error: p.sensor_id
				? 'sensor_id: that sensor does not exist or has no target.'
				: 'Give target_id or sensor_id.'
		};
	const m = await moduloParaAlta(p.module);
	const valores: Record<string, string> = {};
	if (m.ok)
		for (const [k, v] of Object.entries(await propuestasDeAlta(m.h, destino))) valores[k] = v;
	for (const [k, v] of Object.entries(p.parameters ?? {})) valores[k] = String(v);
	return {
		modulo: p.module,
		destino,
		id: p.id ?? '',
		nombre: p.name,
		...(p.method ? { via: p.method } : {}),
		escucha: p.listen_address ?? '',
		valores
	};
}

/*
 * Comprueba un borrador entero, sin escribir: cada pieza como el formulario de
 * alta (módulo autorizado y con licencia, identificador libre, nombre y
 * parámetros contra el esquema del módulo) y lo que diría el elector en su
 * destino; y entre ellas, que no repitan identificador ni publiquen el mismo
 * puerto en la misma dirección del mismo destino. Se usa al armar el borrador,
 * al guardarlo como petición y, otra vez, al aprobarlo.
 */
const aMano = (nombre: string) =>
	`${nombre} is deployed by hand: its steps run on your machines with these values inside, so deploy it from Honeypots, where you see them. A request from an agent only deploys on a sensor.`;

export async function comprobarPiezas(piezas: PiezaPeticion[]): Promise<ResultadoBorrador> {
	const errores: { item: number; errors: string[] }[] = [];
	const buenas: PiezaBorrador[] = [];
	const ids = new Map<string, number>();
	const puertos: { destino: string; escucha: string; puerto: string; item: number }[] = [];
	/* Las direcciones repartidas en este borrador, por destino (enSuDireccion). */
	const reparto: RepartoDirecciones = new Map();
	for (const [i, p] of piezas.entries()) {
		const mal: string[] = [];
		if (p.nombre.length > LARGO_NOMBRE) mal.push(`Display name: up to ${LARGO_NOMBRE} characters.`);
		if (RAROS.test(p.nombre) || RAROS.test(p.id) || RAROS.test(p.escucha))
			mal.push(
				'Name, identifier and listen address cannot contain control or invisible characters.'
			);
		/*
		 * Cada valor, en una línea y sin caracteres de control, de formato
		 * (dirección, ancho cero) ni separadores Unicode: lo que pide un agente se
		 * ve igual en la pantalla de aprobación que lo que se despliega.
		 */
		for (const [k, v] of Object.entries(p.valores)) {
			if (v.length > MAX_VALOR) mal.push(`${k}: up to ${MAX_VALOR} characters.`);
			if (RAROS.test(v))
				mal.push(
					`${k}: a request from an agent cannot contain line breaks, control or invisible characters.`
				);
		}
		const m = await moduloParaAlta(p.modulo);
		if (!m.ok) {
			errores.push({ item: i, errors: [...mal, `module: ${m.error}`] });
			continue;
		}
		/*
		 * Ni HTML que la trampa sirve tal cual (x-html, el servicio a medida) ni
		 * textos de varias líneas (x-multilinea): eso lo escribe una persona en el
		 * alta normal. El agente puede pedir el módulo con sus valores de serie.
		 */
		const props = m.h.parametros.properties as Record<
			string,
			{ 'x-html'?: unknown; 'x-multilinea'?: unknown; title?: string }
		>;
		for (const k of Object.keys(p.valores)) {
			const def = props[k];
			if (def?.['x-html'] || def?.['x-multilinea'])
				mal.push(
					`${def.title ?? k}: this setting is entered by a person when deploying from the console, not by an agent. Leave it out to use the module's default.`
				);
		}
		/* Un módulo que solo se pone a mano ni se intenta (el porqué, más abajo, junto al elector). */
		const pedidaVia = p.via ? m.h.vias.find((v) => v.id === p.via) : undefined;
		if (
			!m.h.vias.some((v) => v.ejecutor === 'contenedor@1') ||
			(pedidaVia && pedidaVia.ejecutor !== 'contenedor@1')
		) {
			errores.push({ item: i, errors: [...mal, aMano(m.h.nombre)] });
			continue;
		}
		const c = await comprobarPedido(m.h, { ...p, escucha: p.escucha });
		if (!c.ok) {
			errores.push({ item: i, errors: [...mal, ...c.errores] });
			continue;
		}
		const otra = ids.get(c.valor.id);
		if (otra !== undefined)
			mal.push(`Identifier: item ${otra} of this draft already uses "${c.valor.id}".`);
		ids.set(c.valor.id, i);
		const simular = (escucha: string | null) =>
			simularAlta({
				honeycosa: m.h,
				destino: c.valor.destino,
				...(c.valor.via ? { via: c.valor.via } : {}),
				parametros: c.valor.parametros,
				escucha
			});
		const avisosDireccion: string[] = [];
		let escucha = c.valor.escucha ?? '';
		let sim: Awaited<ReturnType<typeof simular>> | null = null;
		if (!escucha) {
			/*
			 * Sin dirección pedida, en una máquina con varias: una por trampa, como al
			 * desplegar una plantilla desde la consola (alta.ts, enSuDireccion). Nunca
			 * todas las direcciones en silencio.
			 */
			const x = await enSuDireccion(
				m.h,
				c.valor.destino,
				`pieza:${i}`,
				reparto,
				(d) => simular(d),
				(y) => !y.ok && y.motivos.some((z) => z.codigo === 'puertos.otra-trampa'),
				(y) => y.ok
			);
			if (x.varias && x.elegida && x.r?.ok) {
				escucha = x.elegida;
				sim = x.r;
				avisosDireccion.push(
					`Listen address chosen by the console: ${escucha} (one address per decoy on a machine with several).`
				);
			} else if (x.varias)
				avisosDireccion.push(
					'No free address on this machine for these ports: this decoy would listen on all of its addresses. Give listen_address, or deploy it from Honeypots.'
				);
		} else if (await direccionEnUso(c.valor.destino, escucha))
			/* Al aprobar: la dirección que se eligió libre puede tenerla ya otra trampa. */
			avisosDireccion.push(`Address ${escucha} is now also used by another decoy on this machine.`);
		sim ??= await simular(escucha || null);
		if (!sim.ok) {
			errores.push({
				item: i,
				errors: [...mal, ...sim.errores, ...sim.motivos.map((x) => x.texto)]
			});
			continue;
		}
		/*
		 * Solo lo que pone un sensor. Una vía a mano deja pasos que alguien
		 * ejecuta en una máquina con los valores pegados dentro: no se aprueba a
		 * ciegas desde una petición; se pone desde Honeypots, que enseña los pasos.
		 */
		if (sim.via.ejecutor !== 'contenedor@1') mal.push(aMano(m.h.nombre));
		for (const q of sim.puertos) {
			const puerto = `${q.puerto}/${q.protocolo}`;
			/* Sin dirección se publica en todas: choca con cualquiera de ese destino. */
			const choca = puertos.find(
				(x) =>
					x.destino === sim.destino.id &&
					x.puerto === puerto &&
					(!x.escucha || !escucha || x.escucha === escucha)
			);
			if (choca) mal.push(`Port ${puerto} is also published by item ${choca.item} of this draft.`);
			puertos.push({ destino: sim.destino.id, escucha, puerto, item: i });
		}
		if (mal.length) {
			errores.push({ item: i, errors: mal });
			continue;
		}
		buenas.push({
			modulo: m.h.id,
			destino: sim.destino.id,
			id: c.valor.id,
			nombre: c.valor.nombre,
			via: sim.via.id,
			escucha,
			valores: p.valores,
			module_name: m.h.nombre,
			target_name: sim.destino.nombre,
			sensor: sim.destino.sensor,
			method_name: sim.via.nombre,
			executor: sim.via.ejecutor,
			ports: sim.puertos.map((q) => `${q.puerto}/${q.protocolo}`),
			warnings: [...avisosDireccion, ...sim.avisos.map((a) => a.texto)],
			efectivos: c.valor.parametros
		});
	}
	return errores.length ? { ok: false, errores, piezas: buenas } : { ok: true, piezas: buenas };
}

/* El borrador de draft_deployment (y de request_approval): de lo que pide el agente a piezas comprobadas. */
export async function armarBorrador(pedidas: PiezaPedida[]): Promise<ResultadoBorrador> {
	if (!pedidas.length || pedidas.length > MAX_PIEZAS_BORRADOR)
		return {
			ok: false,
			errores: [{ item: 0, errors: [`A draft has 1 to ${MAX_PIEZAS_BORRADOR} items.`] }],
			piezas: []
		};
	const piezas: PiezaPeticion[] = [];
	const errores: { item: number; errors: string[] }[] = [];
	for (const [i, p] of pedidas.entries()) {
		const x = await aPieza(p);
		if ('error' in x) errores.push({ item: i, errors: [x.error] });
		else piezas.push(x);
	}
	if (errores.length) return { ok: false, errores, piezas: [] };
	return comprobarPiezas(piezas);
}

/* Una pieza del borrador como la ve el agente: en inglés y sin nombres internos. */
export const piezaApi = (p: PiezaBorrador) => ({
	module: p.modulo,
	module_name: p.module_name,
	target: { id: p.destino, name: p.target_name },
	sensor_id: p.sensor,
	id: p.id,
	name: p.nombre,
	method: { id: p.via, name: p.method_name, executor: p.executor },
	listen_address: p.escucha || null,
	ports: p.ports,
	parameters: p.efectivos,
	warnings: p.warnings
});

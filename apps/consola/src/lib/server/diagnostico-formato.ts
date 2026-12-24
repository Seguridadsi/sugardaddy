// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El paquete de diagnóstico para soporte (Ajustes → Diagnostics): la parte pura,
 * sin base de datos. Aquí vive la regla de lo que NUNCA sale:
 *
 *   - Lista blanca, no lista negra: el paquete se arma campo a campo con lo que
 *     `armarDiagnostico` nombra; ninguna fila de la base se vuelca entera, así que un
 *     campo nuevo en una tabla no llega al fichero sin que alguien lo añada aquí.
 *   - Los textos libres (errores, motivos, estados que cuenta un sensor) pasan por
 *     `limpiarTexto`: sin direcciones IP (de atacantes o de la red del cliente), correos,
 *     URL, cabeceras de autorización, pares clave=valor secretos ni cadenas largas que
 *     parezcan un token.
 *   - Nada de eventos, credenciales capturadas, parámetros de las trampas, destinos,
 *     objetivos de las respuestas, configuración de las salidas ni nombres: solo
 *     identificadores internos, versiones, estados y números.
 *   - Última red: `garantia` pasa por el JSON ya serializado y quita lo que parezca una
 *     IP, por si un campo nuevo la colara.
 *
 * Una prueba (diagnostico.spec.ts) fija todo esto con valores hostiles.
 */

export const FORMATO_DIAGNOSTICO = 'sugardaddy-diagnostics/1';
export const MAX_TEXTO = 300;
export const MAX_LISTA = 50;

const QUITADO = '[removed]';

/* IPv4 con cuatro grupos (una versión «0.33.17» tiene tres y no entra). */
const IPV4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d])/g;
/* Candidatas a IPv6: hex y dos puntos; se decide abajo para no confundir una hora. */
const IPV6 = /(?<![\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?![\w:])/gi;
const HORA = /^\d{1,2}(?::\d{2}){2}$/;
const CORREO = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const URL = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi;
const CABECERA = /\b(authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*[^\n]+/gi;
/* Claves con nombre corto que el patrón largo no ve: pass, pwd, sesión, cookie suelta, hash, sal. */
const PAR_CORTO =
	/\b(pass|pwd|passphrase|session|sesion|sid|cookie|hash|salt|sd_sesion)\s*[:=]\s*("[^"]*"|'[^']*'|\S+)/gi;
/* Un JWT (tres tramos en base64url, el primero empieza por eyJ), aunque sea corto. */
const JWT = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*/g;
const BEARER = /\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const PAR_SECRETO =
	/\b([\w-]*(?:password|passwd|secret|token|api[-_]?key|apikey|clave|contrasena|credential|private[-_]?key)[\w-]*)\s*[:=]\s*("[^"]*"|'[^']*'|\S+)/gi;
const SOBRE_CIFRADO = /\bv1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g;
const LARGO_OPACO = /(?<![A-Za-z0-9])[A-Za-z0-9+/_=-]{24,}(?![A-Za-z0-9])/g;

/* Un texto libre sin nada que identifique a un atacante ni a la red, ni secretos. */
export function limpiarTexto(t: unknown, max = MAX_TEXTO): string | null {
	if (typeof t !== 'string' || !t) return null;
	let x = t
		.replace(/[\u0000-\u0008\u000b-\u001f\u007f\u2028\u2029]/g, ' ')
		.replace(URL, '[url]')
		.replace(CABECERA, '$1: ' + QUITADO)
		.replace(BEARER, '$1 ' + QUITADO)
		.replace(PAR_SECRETO, '$1=' + QUITADO)
		.replace(PAR_CORTO, '$1=' + QUITADO)
		.replace(JWT, QUITADO)
		.replace(SOBRE_CIFRADO, QUITADO)
		.replace(CORREO, '[email]')
		.replace(IPV4, '[ip]')
		.replace(IPV6, (m) => {
			const puntos = (m.match(/:/g) ?? []).length;
			if (HORA.test(m)) return m;
			return m.includes('::') || puntos >= 3 || /[a-f]/i.test(m) ? '[ip]' : m;
		})
		.replace(LARGO_OPACO, QUITADO)
		.replace(/\s+/g, ' ')
		.trim();
	if (x.length > max) x = x.slice(0, max - 1) + '…';
	return x || null;
}

/* Última red sobre el JSON ya hecho: ninguna IPv4 sobrevive, venga de donde venga. */
export function garantia(json: string): string {
	return json.replace(IPV4, '[ip]');
}

const iso = (d: Date | string | null | undefined) => (d ? new Date(d).toISOString() : null);

/* ---------------------------------------------------------------- entrada */

export type EntradaSensor = {
	id: string;
	nombre?: string;
	remoto: boolean;
	entorno: string | null;
	retirado: Date | null;
	ultimoLatido: Date | null;
	version: string | null;
	versionAgente: string | null;
	registroPrivado: boolean | null;
	configuracion: {
		version: string;
		estado: string;
		detalle: string | null;
		cuando: string;
	} | null;
	capacidades: {
		motor: Record<string, unknown> | null;
		hechos: Record<string, { motivo?: string }>;
		cuando: string;
	} | null;
};

export type EntradaMuestra = {
	sensor: string;
	cuando: Date;
	cpu: number | null;
	carga1: number | null;
	cpus: number | null;
	memoriaTotal: number | null;
	memoriaLibre: number | null;
	discoTotal: number | null;
	discoLibre: number | null;
	colaPendiente: number | null;
	colaSinEntregar: number | null;
	colaDescartando: boolean | null;
	reloj: number | null;
	trampas: {
		id: string;
		enMarcha: boolean;
		estado: string;
		reinicios: number;
		sinMemoria?: boolean;
	}[];
	procesos: Record<string, { hace: number; fallos: number }> | null;
};

export type EntradaTrampa = {
	id: string;
	nombre?: string;
	modulo: string;
	tipo: string;
	sensor: string;
	activo: boolean;
	via: string;
	ejecutor: string;
	colocacion: string;
	colocacionMotivo: string | null;
	colocacionCuando: Date | null;
	comprobada: Date | null;
};

export type EntradaEjecucion = {
	respuesta: string;
	modo: string;
	estado: string;
	motivo: string | null;
	cuando: Date;
	retirada: Date | null;
};

export type EntradaSalida = {
	id: string;
	tipo: string;
	activa: boolean;
	enviados: number;
	fallosSeguidos: number;
	ultimoEnvio: Date | null;
	ultimoError: string | null;
	ultimoErrorCuando: Date | null;
};

export type EntradaAvisoSalud = { clave: string; codigo: string; desde: Date };

export type EntradaDiagnostico = {
	generado: Date;
	version: string;
	edicion: string;
	nodo: { node: string; plataforma: string; arranque: Date; postgres: string | null };
	sensores: EntradaSensor[];
	muestras: EntradaMuestra[];
	trampas: EntradaTrampa[];
	ejecuciones: EntradaEjecucion[];
	salidas: EntradaSalida[];
	avisosSalud: EntradaAvisoSalud[];
};

/* ---------------------------------------------------------------- salida */

const MOTOR_PERMITIDO = [
	'tipo',
	'modo',
	'version',
	'so',
	'arquitectura',
	'kernel',
	'almacenamiento'
];

function motor(m: Record<string, unknown> | null) {
	if (!m) return null;
	const o: Record<string, string> = {};
	for (const k of MOTOR_PERMITIDO) {
		const v = limpiarTexto(m[k], 120);
		if (v) o[k] = v;
	}
	const e = limpiarTexto(m.error, 200);
	return { ...o, ...(e ? { error: e } : {}) };
}

const ratio = (libre: number | null, total: number | null) =>
	libre === null || !total ? null : Math.round((1 - libre / total) * 1000) / 1000;

/* Id interno de una fila: se deja pasar solo si parece un identificador. */
const idSeguro = (v: unknown) =>
	typeof v === 'string' && /^[A-Za-z0-9._:-]{1,80}$/.test(v) ? v : '[invalid-id]';

/*
 * `nombres` (casilla «Include sensor and trap names», apagada de serie, Kino 2026-12-20):
 * añade `name` a cada sensor y trampa, limpio como cualquier texto libre.
 */
export function armarDiagnostico(e: EntradaDiagnostico, opciones: { nombres?: boolean } = {}) {
	const nombre = (n: string | undefined) => (opciones.nombres ? { name: limpiarTexto(n, 80) } : {});
	const ultimaPorSensor = new Map<string, EntradaMuestra>();
	for (const m of e.muestras) {
		const p = ultimaPorSensor.get(m.sensor);
		if (!p || m.cuando > p.cuando) ultimaPorSensor.set(m.sensor, m);
	}

	const sensores = e.sensores.map((x) => {
		const m = ultimaPorSensor.get(x.id);
		return {
			id: idSeguro(x.id),
			...nombre(x.nombre),
			remote: x.remoto,
			environment: x.entorno,
			retired: x.retirado !== null,
			lastHeartbeat: iso(x.ultimoLatido),
			updaterVersion: limpiarTexto(x.version, 40),
			agentVersion: limpiarTexto(x.versionAgente, 40),
			privateRegistryCredential: x.registroPrivado,
			configurationOrder: x.configuracion
				? {
						version: limpiarTexto(x.configuracion.version, 40),
						state: limpiarTexto(x.configuracion.estado, 20),
						detail: limpiarTexto(x.configuracion.detalle),
						at: limpiarTexto(x.configuracion.cuando, 40)
					}
				: null,
			capabilities: x.capacidades
				? {
						engine: motor(x.capacidades.motor),
						/* Solo qué hechos se conocen y su código, nunca su valor (puede llevar IP). */
						facts: Object.fromEntries(
							Object.entries(x.capacidades.hechos ?? {})
								.slice(0, MAX_LISTA)
								.map(([k, h]) => [limpiarTexto(k, 60) ?? '?', limpiarTexto(h.motivo, 80)])
						),
						at: limpiarTexto(x.capacidades.cuando, 40)
					}
				: null,
			health: m
				? {
						at: iso(m.cuando),
						cpuPercent: m.cpu,
						load1: m.carga1,
						cpus: m.cpus,
						memoryUsed: ratio(m.memoriaLibre, m.memoriaTotal),
						diskUsed: ratio(m.discoLibre, m.discoTotal),
						outputQueueBytes: m.colaPendiente,
						outputQueueSecondsBehind: m.colaSinEntregar,
						outputQueueDropping: m.colaDescartando,
						clockSkewSeconds: m.reloj,
						jobs: Object.fromEntries(
							Object.entries(m.procesos ?? {})
								.slice(0, MAX_LISTA)
								.map(([k, p]) => [
									limpiarTexto(k, 40) ?? '?',
									{ secondsSinceOk: p.hace, failures: p.fallos }
								])
						),
						decoys: m.trampas.slice(0, 200).map((t) => ({
							id: idSeguro(t.id),
							running: t.enMarcha,
							state: limpiarTexto(t.estado, 40),
							restarts: t.reinicios,
							outOfMemory: !!t.sinMemoria
						}))
					}
				: null
		};
	});

	const trampas = e.trampas.map((t) => ({
		id: idSeguro(t.id),
		...nombre(t.nombre),
		module: idSeguro(t.modulo),
		type: t.tipo,
		sensor: idSeguro(t.sensor),
		active: t.activo,
		path: limpiarTexto(t.via, 40),
		executor: limpiarTexto(t.ejecutor, 40),
		placement: t.colocacion,
		placementReason: limpiarTexto(t.colocacionMotivo, 80),
		placementAt: iso(t.colocacionCuando),
		verifiedAt: iso(t.comprobada)
	}));

	/* Las órdenes: lo último que se mandó hacer (respuestas, sin objetivo ni evento) y el estado de las de configuración de los sensores. */
	const ordenes = {
		responses: e.ejecuciones.slice(0, MAX_LISTA).map((x) => ({
			response: idSeguro(x.respuesta),
			mode: x.modo,
			state: x.estado,
			reason: limpiarTexto(x.motivo),
			at: iso(x.cuando),
			undone: x.retirada !== null
		})),
		sensorConfiguration: sensores
			.filter((s) => s.configurationOrder)
			.map((s) => ({ sensor: s.id, ...s.configurationOrder }))
	};

	const errores = [
		...e.ejecuciones
			.filter((x) => x.estado === 'fallida')
			.slice(0, MAX_LISTA)
			.map((x) => ({
				source: 'response',
				ref: idSeguro(x.respuesta),
				at: iso(x.cuando),
				message: limpiarTexto(x.motivo)
			})),
		...e.salidas
			.filter((x) => x.ultimoError)
			.map((x) => ({
				source: 'output',
				ref: idSeguro(x.id),
				at: iso(x.ultimoErrorCuando),
				message: limpiarTexto(x.ultimoError)
			})),
		...e.sensores
			.filter((x) => x.configuracion?.estado === 'fallida')
			.map((x) => ({
				source: 'sensor-configuration',
				ref: idSeguro(x.id),
				at: limpiarTexto(x.configuracion?.cuando, 40),
				message: limpiarTexto(x.configuracion?.detalle)
			}))
	]
		.sort((a, b) => (b.at ?? '').localeCompare(a.at ?? ''))
		.slice(0, MAX_LISTA);

	return {
		format: FORMATO_DIAGNOSTICO,
		generatedAt: e.generado.toISOString(),
		node: {
			version: limpiarTexto(e.version, 40),
			edition: e.edicion,
			nodeRuntime: limpiarTexto(e.nodo.node, 40),
			platform: limpiarTexto(e.nodo.plataforma, 60),
			startedAt: e.nodo.arranque.toISOString(),
			postgres: limpiarTexto(e.nodo.postgres, 80)
		},
		sensors: sensores,
		decoys: trampas,
		outputs: e.salidas.map((x) => ({
			id: idSeguro(x.id),
			type: idSeguro(x.tipo),
			active: x.activa,
			sent: x.enviados,
			consecutiveFailures: x.fallosSeguidos,
			lastSentAt: iso(x.ultimoEnvio)
		})),
		healthAlerts: e.avisosSalud.map((a) => ({
			key: limpiarTexto(a.clave, 120),
			code: limpiarTexto(a.codigo, 80),
			since: iso(a.desde)
		})),
		orders: ordenes,
		errors: errores,
		includesNames: !!opciones.nombres,
		excluded: `No events, captured credentials, decoy parameters, destinations, response targets, output configuration,${opciones.nombres ? '' : ' names,'} secrets, keys, tokens or IP addresses.`
	};
}

export type Diagnostico = ReturnType<typeof armarDiagnostico>;

export const serializarDiagnostico = (d: Diagnostico) =>
	garantia(JSON.stringify(d, null, 2) + '\n');

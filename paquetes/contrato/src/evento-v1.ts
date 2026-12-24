// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Contrato de eventos v1 (D9): el formato de SALIDA estable, versionado y en
 * inglés que dan la API /api/v1/events y las salidas que lo eligen (webhook
 * firmado, syslog JSON). Es una traducción: la línea firmada de `eventos` no
 * se toca y sigue siendo la fuente de verdad.
 *
 * El esquema manda (esquemas/evento-salida-v1.schema.json, publicado en
 * docs/event-contract-v1.md). Estos vocabularios son su espejo: la prueba de
 * contrato (evento-v1.spec.ts) falla si se separan, y también si el mapeo
 * ATT&CK de «Qué hacer ahora» usa una técnica que el esquema no lista.
 *
 * Política de versiones: schema_version = MAYOR.MENOR. Dentro de la 1, solo
 * cambios que suman (campos opcionales nuevos, valores nuevos de un
 * vocabulario), cada uno con su menor nueva. Quitar o cambiar el sentido de
 * algo es una 2, que convive con la 1.
 *
 * Aquí no hay red, ni base de datos, ni nada de la consola: entra lo que el
 * llamante ya sabe (EntradaEventoV1) y sale el objeto. El llamante decide qué
 * detalle entra: las salidas, el del evento (con las credenciales como las
 * pida la salida); la API, solo la lista permitida y sin credenciales.
 */
import { isIP } from 'node:net';
import { Ajv2020 } from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import esquema from './esquemas/evento-salida-v1.schema.json' with { type: 'json' };
import type { Accion, OrigenEvidencia, Severidad, TipoTrampa } from './tipos.ts';

export const ESQUEMA_V1 = esquema;
export const ID_ESQUEMA_V1 = esquema.$id;
/* La menor sube con cada cambio que suma; la mayor no cambia en este fichero. */
export const VERSION_CONTRATO_V1 = '1.2';

export const SEVERIDAD_V1 = {
	baja: 'low',
	media: 'medium',
	alta: 'high',
	critica: 'critical'
} as const satisfies Record<Severidad, string>;

export const TIPO_EVENTO_V1 = {
	conexion: 'connection',
	autenticacion: 'authentication',
	comando: 'command',
	lectura: 'read',
	escritura: 'write',
	descarga: 'download',
	baliza: 'beacon',
	otra: 'other'
} as const satisfies Record<Accion, string>;

export const CATEGORIA_TRAMPA_V1 = {
	contenedor: 'service',
	fichero: 'file',
	token: 'token',
	identidad: 'identity'
} as const satisfies Record<TipoTrampa, string>;

/* De dónde sale la prueba (desde la 1.2). La correlación inferida se sumará con su motor. */
export const FUENTE_EVIDENCIA_V1 = {
	directa: 'direct',
	'auditoria-nube': 'cloud_audit',
	'registro-destino': 'target_log'
} as const satisfies Record<OrigenEvidencia, string>;

export const CLASIFICACIONES_V1 = [
	'test_event',
	'expected_test',
	'benign_infra',
	'suspicious',
	'confirmed_malicious'
] as const;
export type ClasificacionV1 = (typeof CLASIFICACIONES_V1)[number];

export const CONFIANZAS_V1 = ['low', 'medium', 'high'] as const;
export type ConfianzaV1 = (typeof CONFIANZAS_V1)[number];

export const VEREDICTOS_AGENTE_V1 = ['suspected', 'confirmed'] as const;
export type VeredictoAgenteV1 = (typeof VEREDICTOS_AGENTE_V1)[number];

export type SeveridadV1 = (typeof SEVERIDAD_V1)[Severidad];

type Ref = { id: string; name: string };

export type ProductorV1 = { vendor: 'SeguridadSI'; product: 'Sugardaddy'; version: string };

export type EventoV1 = {
	schema: 'sugardaddy.event';
	schema_version: string;
	kind: 'event';
	id: string;
	time: string;
	received_time: string;
	event_type: (typeof TIPO_EVENTO_V1)[Accion];
	severity: SeveridadV1;
	sensor_severity: SeveridadV1;
	classification: ClasificacionV1;
	confidence: ConfianzaV1;
	alert: { reason: string } | null;
	decoy: {
		id: string;
		name: string;
		module: string;
		category: (typeof CATEGORIA_TRAMPA_V1)[TipoTrampa];
	};
	sensor: Ref;
	node: Ref;
	source: { ip: string | null; port: number | null; ip_hidden: boolean; engine_ip?: string | null };
	connection_established: boolean;
	/* El mapeo de MITRE ATT&CK es de Sugardaddy Cloud («Qué hacer ahora»): en Community, null. */
	attack: { technique_id: string; technique_name: string; url: string } | null;
	ai_agent: { verdict: VeredictoAgenteV1; tool: string | null } | null;
	/* Desde la 1.2, y solo si se sabe: de dónde sale la prueba de este evento. */
	evidence?: { source: (typeof FUENTE_EVIDENCIA_V1)[OrigenEvidencia] };
	untrusted: {
		username: string | null;
		hostname: string | null;
		details: Record<string, unknown>;
		raw?: string;
	};
	producer: ProductorV1;
};

export type AvisoV1 = {
	schema: 'sugardaddy.notice';
	schema_version: string;
	kind: 'notice';
	id: string;
	time: string;
	severity: SeveridadV1;
	code: string;
	title: string;
	text: string;
	status: 'open' | 'resolved';
	subject: { type: string; id: string; name: string } | null;
	node: Ref;
	data: Record<string, unknown>;
	producer: ProductorV1;
};

export type MensajeV1 = EventoV1 | AvisoV1;

export type EntregaV1 = {
	schema: 'sugardaddy.delivery';
	schema_version: string;
	node: Ref | null;
	output: Ref;
	sent_time: string;
	digest: boolean;
	messages: MensajeV1[];
};

/* Lo que sabe el llamante de un evento: la línea firmada y lo que añadió la consola. */
export type EntradaEventoV1 = {
	id: string;
	cuando: string;
	recibido: string;
	/* La que enseña la consola (sube a crítica con alerta) y la que firmó el sensor. */
	severidad: Severidad;
	severidadSensor: Severidad;
	alerta: string | null;
	accion: Accion;
	conexionEstablecida: boolean;
	trampa: { id: string; nombre: string; modulo: string; tipo: TipoTrampa };
	sensor: { id: string; nombre: string };
	nodo: { id: string; nombre: string };
	origen: { ip?: string; puerto?: number; usuario?: string; equipo?: string; oculta?: boolean };
	/* El detalle que puede salir (lo decide el llamante) y, para leer el agente de IA, el entero. */
	detalle?: Record<string, unknown>;
	detalleCompleto?: Record<string, unknown>;
	crudo?: string;
	/* Lo que la consola sabe del evento: «Probar», ventana de pentest, escáner u origen conocido. */
	prueba?: boolean;
	pentest?: boolean;
	escaner?: string | null;
	conocido?: boolean;
	/* De dónde sale la prueba (origenEvidencia de la honeycosa de la trampa); sin él, no se dice. */
	origenEvidencia?: OrigenEvidencia;
};

export type EntradaAvisoV1 = {
	id: string;
	cuando: string;
	severidad: Severidad;
	codigo: string;
	titulo: string;
	texto: string;
	resuelto?: boolean;
	sobre?: { tipo: string; id: string; nombre: string } | null;
	datos?: Record<string, unknown>;
	nodo: { id: string; nombre: string };
};

export const productorV1 = (version: string): ProductorV1 => ({
	vendor: 'SeguridadSI',
	product: 'Sugardaddy',
	version: version.replace(/[^\x21-\x7e]/g, '') || 'dev'
});

const ipValida = (x: unknown): string | null => (typeof x === 'string' && isIP(x) !== 0 ? x : null);

const puertoValido = (x: unknown): number | null =>
	typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 65535 ? x : null;

/*
 * El agente de IA que marca el honeypot en su detalle (agente_ia, herramienta_ia;
 * ver apps/consola/src/lib/agente-ia.ts). Lo escribe el honeypot, no el atacante.
 */
export function agenteIaV1(
	detalle: Record<string, unknown> | null | undefined
): EventoV1['ai_agent'] {
	const v = detalle?.agente_ia;
	if (v !== 'suspected' && v !== 'confirmed') return null;
	const h = detalle?.herramienta_ia;
	const tool = typeof h === 'string' ? h.trim().slice(0, 80) : '';
	return { verdict: v, tool: tool || null };
}

/*
 * Clasificación y confianza, de lo más seguro a lo menos:
 *   - «Probar» de la consola → test_event; dentro de una ventana de pentest →
 *     expected_test; un escáner conocido u origen conocido → benign_infra. Lo
 *     sabe la propia consola: confianza alta.
 *   - Lo demás es suspicious. Confianza alta si la consola lo marcó como alerta
 *     o el honeypot confirma un agente de IA; media si la severidad es alta o
 *     crítica, o si hubo conexión y el atacante se autenticó, ejecutó, escribió
 *     o descargó; baja en el resto (una conexión suelta, un escaneo).
 *   - confirmed_malicious (desde la 1.1, decidido el 2026-11-25): tocar una
 *     trampa no prueba la intención, pero usarla sí. Sale, con confianza alta,
 *     cuando en una trampa de servicio hubo conexión de verdad y el atacante
 *     ejecutó órdenes o descargó algo, o cuando alguien se autenticó con una
 *     identidad cebo (una cuenta que solo existe como trampa). Un escaneo, una
 *     conexión suelta o un fichero cebo abierto (puede ser un curioso de dentro)
 *     siguen siendo suspicious. Lo que sabe la consola (prueba, pentest, origen
 *     conocido) va antes.
 */
export function clasificarV1(
	e: Pick<
		EntradaEventoV1,
		| 'prueba'
		| 'pentest'
		| 'escaner'
		| 'conocido'
		| 'alerta'
		| 'severidad'
		| 'accion'
		| 'conexionEstablecida'
	> & { trampa?: Pick<EntradaEventoV1['trampa'], 'tipo'> },
	agente: EventoV1['ai_agent']
): { classification: ClasificacionV1; confidence: ConfianzaV1 } {
	if (e.prueba) return { classification: 'test_event', confidence: 'high' };
	if (e.pentest) return { classification: 'expected_test', confidence: 'high' };
	if (e.escaner || e.conocido) return { classification: 'benign_infra', confidence: 'high' };
	const tipo = e.trampa?.tipo;
	if (
		(tipo === 'contenedor' &&
			e.conexionEstablecida &&
			(e.accion === 'comando' || e.accion === 'descarga')) ||
		(tipo === 'identidad' && e.accion === 'autenticacion')
	)
		return { classification: 'confirmed_malicious', confidence: 'high' };
	if (e.alerta || agente?.verdict === 'confirmed')
		return { classification: 'suspicious', confidence: 'high' };
	const activa = ['autenticacion', 'comando', 'escritura', 'descarga'].includes(e.accion);
	if (e.severidad === 'alta' || e.severidad === 'critica' || (e.conexionEstablecida && activa))
		return { classification: 'suspicious', confidence: 'medium' };
	return { classification: 'suspicious', confidence: 'low' };
}

export function eventoV1(e: EntradaEventoV1, version: string): EventoV1 {
	const o = e.origen ?? {};
	const agente = agenteIaV1(e.detalleCompleto ?? e.detalle);
	const ip = ipValida(o.ip);
	return {
		schema: 'sugardaddy.event',
		schema_version: VERSION_CONTRATO_V1,
		kind: 'event',
		id: e.id,
		time: new Date(e.cuando).toISOString(),
		received_time: new Date(e.recibido).toISOString(),
		event_type: TIPO_EVENTO_V1[e.accion] ?? 'other',
		severity: SEVERIDAD_V1[e.severidad],
		sensor_severity: SEVERIDAD_V1[e.severidadSensor],
		...clasificarV1(e, agente),
		alert: e.alerta ? { reason: e.alerta } : null,
		decoy: {
			id: e.trampa.id,
			name: e.trampa.nombre,
			module: e.trampa.modulo,
			category: CATEGORIA_TRAMPA_V1[e.trampa.tipo] ?? 'service'
		},
		sensor: { id: e.sensor.id, name: e.sensor.nombre },
		node: { id: e.nodo.id, name: e.nodo.nombre },
		source: o.oculta
			? { ip: null, port: puertoValido(o.puerto), ip_hidden: true, engine_ip: ip }
			: { ip, port: puertoValido(o.puerto), ip_hidden: false },
		connection_established: e.conexionEstablecida,
		attack: null,
		ai_agent: agente,
		...(e.origenEvidencia ? { evidence: { source: FUENTE_EVIDENCIA_V1[e.origenEvidencia] } } : {}),
		untrusted: {
			username: typeof o.usuario === 'string' ? o.usuario : null,
			hostname: typeof o.equipo === 'string' ? o.equipo : null,
			details: e.detalle ?? {},
			...(typeof e.crudo === 'string' ? { raw: e.crudo } : {})
		},
		producer: productorV1(version)
	};
}

export function avisoV1(a: EntradaAvisoV1, version: string): AvisoV1 {
	return {
		schema: 'sugardaddy.notice',
		schema_version: VERSION_CONTRATO_V1,
		kind: 'notice',
		id: a.id,
		time: new Date(a.cuando).toISOString(),
		severity: SEVERIDAD_V1[a.severidad],
		code: a.codigo,
		title: a.titulo,
		text: a.texto,
		status: a.resuelto ? 'resolved' : 'open',
		subject: a.sobre ? { type: a.sobre.tipo, id: a.sobre.id, name: a.sobre.nombre } : null,
		node: { id: a.nodo.id, name: a.nodo.nombre },
		data: a.datos ?? {},
		producer: productorV1(version)
	};
}

export function entregaV1(
	mensajes: MensajeV1[],
	sobre: { salida: { id: string; nombre: string }; resumen: boolean },
	enviado = new Date()
): EntregaV1 {
	return {
		schema: 'sugardaddy.delivery',
		schema_version: VERSION_CONTRATO_V1,
		node: mensajes[0]?.node ?? null,
		output: { id: sobre.salida.id, name: sobre.salida.nombre },
		sent_time: enviado.toISOString(),
		digest: sobre.resumen,
		messages: mensajes
	};
}

/* ---------- validación (pruebas de contrato, y quien quiera comprobar lo que emite) ---------- */

const ajv = new Ajv2020({ allErrors: true, strict: true, allowUnionTypes: true });
addFormats.default(ajv);
ajv.addSchema(esquema);
const validador = {
	mensaje: ajv.getSchema(esquema.$id)!,
	evento: ajv.getSchema(`${esquema.$id}#/$defs/event`)!,
	aviso: ajv.getSchema(`${esquema.$id}#/$defs/notice`)!,
	entrega: ajv.getSchema(`${esquema.$id}#/$defs/delivery`)!
};

export function validarV1(
	que: keyof typeof validador,
	x: unknown
): { ok: true } | { ok: false; errores: string[] } {
	const v = validador[que];
	return v(x)
		? { ok: true }
		: { ok: false, errores: (v.errors ?? []).map((e) => `${e.instancePath || '/'} ${e.message}`) };
}

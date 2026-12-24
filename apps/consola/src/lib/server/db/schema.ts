// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Esquema de la consola del nodo.
 *
 * Dos reglas:
 *
 * 1. EL EVENTO ES LA LÍNEA. Cada evento se guarda con los bytes exactos que
 *    emitió el sensor (`linea`) y su hash. Las demás columnas son copias para
 *    poder filtrar; si alguna vez no coinciden, manda la línea.
 *
 * 2. NADA SE BORRA SIN DEJAR RASTRO. Las decisiones (aprobar, añadir a una
 *    lista, cambiar una regla) quedan en `auditoria`, que solo crece.
 */

import { sql } from 'drizzle-orm';
import {
	bigint,
	bigserial,
	boolean,
	check,
	integer,
	index,
	jsonb,
	pgTable,
	primaryKey,
	real,
	smallint,
	text,
	timestamp,
	uniqueIndex,
	uuid,
	type AnyPgColumn
} from 'drizzle-orm/pg-core';
import type {
	Accion,
	Capacidades,
	Colocacion,
	DescripcionDestino,
	Marca,
	PasosGenerados,
	PiezaPlantilla,
	Severidad
} from '@sugardaddy/contrato';

const creado = () => timestamp('creado', { withTimezone: true }).notNull().defaultNow();

export type CortafuegosNube = { proveedor: 'azure'; nsg: string };

/*
 * La conexión de un destino de tipo tenant con su nube. Dos, cada una con su aplicación de
 * Entra y en su columna:
 * - graph (destinos.conexion, D3): Microsoft Graph con Sites.Selected, para colocar ficheros
 *   cebo en SharePoint y OneDrive (lib/server/conectores/graph.ts);
 * - intune (destinos.conexion_intune, docs/diseno/intune.md): Graph con
 *   DeviceManagementScripts.ReadWrite.All y Group.Read.All, para repartir trampas por
 *   Intune a los equipos Windows (lib/server/conectores/intune-graph.ts). limpiezaDias es
 *   cuánto corre el script de limpieza antes de borrarlo (7 si no se dice);
 * - sentinel (destinos.conexion_sentinel, docs/diseno/sentinel-lectura.md, Cloud, módulo
 *   simulacion): LECTURA del Log Analytics de su Microsoft Sentinel, con un rol de solo
 *   lectura sobre el workspace (lib/server/conectores/sentinel-lectura-api.ts). espacio es el
 *   id de recurso de Azure del workspace; espacioId, su «Workspace ID» (customerId), que
 *   apunta la prueba.
 * El secreto va cifrado con la clave del nodo (secretos.ts, contexto «conexion:<destino>»,
 * «conexion-intune:<destino>» o «conexion-sentinel:<destino>»), nunca en claro. «estado» es lo que vio la última prueba: de
 * él salen los hechos conexion.graph.estado y conexion.intune.estado del destino.
 */
export type ConexionDestino = {
	tipo: 'graph' | 'intune' | 'sentinel';
	tenant: string;
	aplicacion: string;
	secreto: string;
	estado: 'activa' | 'fallo' | 'sin-probar';
	error?: string;
	comprobada?: string;
	limpiezaDias?: number;
	espacio?: string;
	espacioId?: string;
};

export const sensores = pgTable('sensores', {
	id: text('id').primaryKey(),
	nombre: text('nombre').notNull(),
	/*
	 * Lo que escribía una consola anterior a «red» y «vlan»: ya no se lee ni se
	 * escribe. Se queda, sin NOT NULL, para que esa consola siga funcionando si
	 * el nodo vuelve atrás a ella tras actualizarse.
	 */
	segmento: text('segmento'),
	/*
	 * La red de su máquina (CIDR IPv4, p. ej. 10.70.0.0/24) y su VLAN, si se
	 * saben. Las detecta el instalador (el del nodo para el sensor local, el
	 * de su línea para uno remoto); las dos se cambian en Sensores.
	 */
	red: text('red'),
	vlan: integer('vlan'),
	/*
	 * Cómo llama el cliente a esa red («Servidores», «Sede de Bilbao»). Lo escribe
	 * él, en el mapa o en Sensores; sin él, la red se enseña por su CIDR. También
	 * separa en el mapa dos sedes que usan el mismo rango.
	 */
	redNombre: text('red_nombre'),
	/*
	 * Dónde está este sensor, para decidir qué respuesta tiene sentido (ver
	 * lib/entorno.ts): «dentro» de la red, «perimetro-web» de cara a internet o
	 * «aislada». Es el defecto cómodo para todas sus trampas; cada honeypot puede
	 * afinarlo. Nulo = sin entorno (el motor se comporta como antes).
	 */
	entorno: text('entorno', { enum: ['dentro', 'perimetro-web', 'aislada'] }),
	/*
	 * Si se registra lo que viene de la dirección de red de la propia máquina del
	 * sensor. Por defecto no: lo suyo no es un ataque, salvo que se quiera probar a mano.
	 * Las pruebas de la consola se registran siempre. Quien lo aplica es el sensor
	 * (cmd/sensor/propio.go), porque tirar el evento en la consola rompería la cadena.
	 */
	registrarPropio: boolean('registrar_propio').notNull().default(false),
	/* sha256 del token del sensor. El token solo se ve una vez, al darlo de alta. */
	claveHash: text('clave_hash').notNull(),
	/*
	 * El token que se le ha dado al reinstalar y aún no ha usado: el anterior
	 * sigue valiendo hasta que el sensor llega con este (gestion.ts, prepararToken).
	 * Así una reinstalación que no termina no deja fuera al sensor que funciona.
	 */
	claveHashSiguiente: text('clave_hash_siguiente'),
	claveSiguienteDesde: timestamp('clave_siguiente_desde', { withTimezone: true }),
	/* Hash de la última línea aceptada: la siguiente tiene que traerlo en hashAnterior. */
	ultimoHash: text('ultimo_hash').notNull().default('0'.repeat(64)),
	ultimoLatido: timestamp('ultimo_latido', { withTimezone: true }),
	/* En otra máquina (otra VLAN, sede o nube), instalado con su propia línea. */
	remoto: boolean('remoto').notNull().default(false),
	/*
	 * La IP desde la que llega a la consola un sensor remoto, la última vista.
	 * Con el acceso a la consola limitado (docs/diseno/acceso-consola.md), su
	 * máquina tiene que estar en la lista: así se propone y se avisa si falta.
	 */
	direccion: text('direccion'),
	/*
	 * En qué IP ve a la consola la máquina de un sensor remoto que no resuelve su
	 * nombre (uno en internet, otra sede sin el DNS del cliente). La indica quien
	 * lo da de alta; su línea y su instalador fijan esa resolución sin tocar la
	 * máquina a mano (sensores-remotos.ts). Nulo: resuelve el nombre por su cuenta.
	 */
	consolaIp: text('consola_ip'),
	/*
	 * Cuándo se quitó un sensor que ya había entregado eventos: su fila se queda
	 * (la cadena de eventos tiene que seguir verificable) con el token invalidado,
	 * y en Sensores sale aparte, como retirado. Darlo de alta otra vez con el mismo
	 * identificador lo reactiva y lo deja en nulo (gestion.ts).
	 */
	retirado: timestamp('retirado', { withTimezone: true }),
	/* Versión que dice tener su actualizador; solo los remotos, el local va con el nodo. */
	version: text('version'),
	/*
	 * Las raíces en las que confía un sensor remoto para hablar con la consola:
	 * el sha256 (hex) de su ca-consola.crt, tal como lo dice su actualizador
	 * (docs/diseno/ca-nodo.md). Si no es el de las raíces que da la consola,
	 * aún no tiene la nueva y el nodo no debe cambiar de raíz sin avisarlo.
	 */
	caConfiada: text('ca_confiada'),
	/* Cómo quedó la configuración firmada en un sensor remoto (desde la 0.12). */
	configuracion: jsonb('configuracion').$type<{
		version: string;
		estado: 'aplicando' | 'aplicada' | 'fallida';
		detalle: string | null;
		cuando: string;
	}>(),
	/*
	 * Si al pedir el plan dice que tiene credencial del registro privado. Sin
	 * ella recibe la imagen pública de una trampa si el módulo la trae
	 * (contenedor.imagenPublica); si no, esa trampa no se le manda y queda en
	 * espera, con su motivo en trampas.donde, hasta que se ponga al día.
	 */
	registroPrivado: boolean('registro_privado'),
	/*
	 * Lo que el sensor cuenta de su máquina en cada informe de estado (desde
	 * la 0.13.1): su motor de contenedores, o por qué no puede usarlo, y los
	 * hechos que sabe, como red.ipOrigenReal. Ver leerCapacidades en el contrato.
	 */
	capacidades: jsonb('capacidades').$type<Capacidades & { cuando: string }>(),
	/*
	 * La versión del agente según la cabecera Sugardaddy-Version de su último
	 * plan (la escribe la ruta del plan solo si cambia). No es «version», que
	 * es la que dice el actualizador de un sensor remoto.
	 */
	versionAgente: text('version_agente'),
	/*
	 * El cortafuegos de la nube que tiene delante su máquina, para que la consola
	 * pueda abrir en él los puertos de sus honeypots (ficha del sensor, pestaña
	 * «Firewall»). Hoy, un grupo de seguridad de red de Azure por su id de recurso;
	 * otra nube añade su proveedor. La credencial no va aquí: es la del conector
	 * de esa nube. Nulo: no se ha indicado y se abre a mano.
	 */
	cortafuegosNube: jsonb('cortafuegos_nube').$type<CortafuegosNube>(),
	creado: creado()
});

/*
 * Los sitios donde se pone algo (docs/diseno/modulo-despliegue.md §5): una
 * máquina con sensor, que se crea con él, o un servidor, una web o un tenant
 * que el cliente describe con el formulario corto. El id no depende del
 * sensor: el destino de un sensor se busca siempre por «sensor».
 *
 * Lo que cuenta el sensor de su máquina no se copia aquí: se lee de
 * sensores.capacidades y se junta al leer con lo que dijo el cliente
 * («descripcion»), que un sensor nunca pisa.
 */
export const destinos = pgTable(
	'destinos',
	{
		id: text('id').primaryKey(),
		nombre: text('nombre').notNull(),
		/* maquina, fileserver, web… Contrato abierto: se valida en TypeScript, no con un CHECK. */
		tipo: text('tipo').notNull(),
		/*
		 * Si una consola anterior (tras volver atrás) borra el sensor, el destino
		 * se queda sin él en lugar de dar un error.
		 */
		sensor: text('sensor').references(() => sensores.id, { onDelete: 'set null' }),
		/* Las respuestas del formulario corto (DescripcionDestino). */
		descripcion: jsonb('descripcion').$type<DescripcionDestino>().notNull().default({}),
		/*
		 * La conexión con su nube (un tenant): nula en todos los demás y en los de antes.
		 * Una consola anterior ni la lee: sus INSERT no la mencionan.
		 */
		conexion: jsonb('conexion').$type<ConexionDestino>(),
		/* La de Intune (tipo intune), aparte: otra aplicación, otro secreto. Nula si no la tiene. */
		conexionIntune: jsonb('conexion_intune').$type<ConexionDestino>(),
		/* La de lectura de Sentinel (tipo sentinel), aparte de las dos: solo lee, otra aplicación. */
		conexionSentinel: jsonb('conexion_sentinel').$type<ConexionDestino>(),
		activo: boolean('activo').notNull().default(true),
		creado: creado()
	},
	(t) => [
		uniqueIndex('destinos_sensor')
			.on(t.sensor)
			.where(sql`${t.sensor} IS NOT NULL`)
	]
);

/*
 * Líneas de instalación de sensores remotos. Solo se guarda el hash del
 * código: vale una vez y caduca a las 24 horas.
 */
export const instaladoresSensor = pgTable('instaladores_sensor', {
	codigoHash: text('codigo_hash').primaryKey(),
	sensor: text('sensor')
		.notNull()
		.references(() => sensores.id),
	caduca: timestamp('caduca', { withTimezone: true }).notNull(),
	usado: timestamp('usado', { withTimezone: true }),
	creado: creado()
});

/*
 * Certificados de cliente de los sensores remotos (docs/diseno/mtls-sensores.md).
 * Los firma la CA de sensores de la consola; aquí solo queda lo público: la
 * huella (sha256 del DER, en minúsculas, como la da Caddy), la serie y la
 * vigencia. estado: actual (el que tiene que presentar), anterior (el de antes
 * de una renovación, hasta que llega con el nuevo) o revocado.
 */
export const certificadosSensor = pgTable(
	'certificados_sensor',
	{
		huella: text('huella').primaryKey(),
		sensor: text('sensor')
			.notNull()
			.references(() => sensores.id, { onDelete: 'cascade' }),
		serie: text('serie').notNull(),
		estado: text('estado').notNull(),
		desde: timestamp('desde', { withTimezone: true }).notNull(),
		hasta: timestamp('hasta', { withTimezone: true }).notNull(),
		/* La primera vez que llegó con él: desde entonces, sin él no entra. */
		visto: timestamp('visto', { withTimezone: true }),
		revocado: timestamp('revocado', { withTimezone: true }),
		creado: creado()
	},
	(t) => [index('certificados_sensor_sensor').on(t.sensor, t.estado)]
);

export const COLOCACIONES = [
	'por-colocar',
	'colocada',
	'comprobada',
	'degradada',
	'retirando'
] as const satisfies readonly Colocacion[];

/*
 * Todo lo que se añadió con el módulo de despliegue (0012) admite nulos o
 * tiene valor por defecto: la consola anterior, a la que vuelve el
 * actualizador sin restaurar la base de datos, sigue insertando trampas sin
 * esas columnas y borrando sin comprobar nada más.
 */
export const trampas = pgTable(
	'trampas',
	{
		id: text('id').primaryKey(),
		nombre: text('nombre').notNull(),
		modulo: text('modulo').notNull(),
		tipo: text('tipo', { enum: ['contenedor', 'fichero', 'token', 'identidad'] }).notNull(),
		/*
		 * El sensor que la despliega o, en una trampa manual, el que recibe su
		 * señal (el de la trampa objetivo).
		 */
		sensor: text('sensor')
			.notNull()
			.references(() => sensores.id),
		donde: text('donde').notNull(),
		/* Ya validados contra el esquema del módulo al darlo de alta. */
		parametros: jsonb('parametros').$type<Record<string, unknown>>().notNull().default({}),
		activo: boolean('activo').notNull().default(true),
		/*
		 * El entorno de ESTA trampa, si se afina aparte de su sensor (lib/entorno.ts).
		 * Nulo = hereda el del sensor. Gana lo más específico (trampa sobre sensor).
		 */
		entorno: text('entorno', { enum: ['dentro', 'perimetro-web', 'aislada'] }),
		/*
		 * La dirección de la máquina de su sensor, de las varias que tenga, en la
		 * que se publican sus puertos y solo en ella (una trampa de contenedor).
		 * Nula = en todas, que es lo de siempre y lo que deja una consola anterior.
		 */
		escucha: text('escucha'),
		/*
		 * Dónde está puesta. Nula = la máquina de su sensor, que es lo que deja
		 * el INSERT de una consola anterior (scripts/destinos.mjs lo completa al
		 * arrancar); pasa a NOT NULL dos versiones después de la 0012.
		 */
		destino: text('destino').references(() => destinos.id),
		/* La vía del manifiesto con que se puso (o uno de sus «antes»). */
		via: text('via').notNull().default('contenedor'),
		ejecutor: text('ejecutor').notNull().default('contenedor@1'),
		colocacion: text('colocacion', { enum: COLOCACIONES }).notNull().default('por-colocar'),
		/* Código del último motivo (fase.causa): por qué está por colocar o degradada. */
		colocacionMotivo: text('colocacion_motivo'),
		colocacionCuando: timestamp('colocacion_cuando', { withTimezone: true }),
		/* El primer evento real recibido por su señal: «activa» solo desde entonces. */
		comprobada: timestamp('comprobada', { withTimezone: true }),
		/* manual@1: los pasos de colocar y de retirar tal como se generaron. */
		manual: jsonb('manual').$type<PasosGenerados>(),
		/*
		 * La trampa que recibe su señal (fuente «trampa»). Si una consola
		 * anterior borra esa trampa, aquí queda nulo y esta se ve «sin señal»;
		 * la consola de hoy no deja retirarla mientras tenga dependientes.
		 */
		senalTrampa: text('senal_trampa').references((): AnyPgColumn => trampas.id, {
			onDelete: 'set null'
		}),
		/*
		 * La credencial cebo a la que sustituye esta, si nació de rotarla o reapuntarla
		 * (reapuntar.ts, ponerGemela). Nulo cuando la vieja ya se ha borrado.
		 */
		sustituye: text('sustituye').references((): AnyPgColumn => trampas.id, {
			onDelete: 'set null'
		}),
		/*
		 * La plantilla de la que salió (contrato, plantilla.ts), del catálogo o propia;
		 * nula si se puso suelta. Sin clave foránea: las del catálogo no están en la
		 * base, y una propia borrada deja sus trampas puestas con su grupo.
		 */
		plantilla: text('plantilla'),
		/*
		 * La política de lo sembrado (D7, inventario de colocaciones): cuándo caduca
		 * (se retira sola) y cada cuántos días se rota (se vuelve a acuñar y a colocar
		 * con la plantilla de hoy). Nulas = ni caduca ni rota, que es lo de antes.
		 * Cada copia colocada se apunta en «colocaciones».
		 */
		caduca: timestamp('caduca', { withTimezone: true }),
		rotarDias: integer('rotar_dias'),
		creado: creado()
	},
	(t) => [
		check('trampas_rotar_dias', sql`${t.rotarDias} IS NULL OR ${t.rotarDias} BETWEEN 1 AND 3650`),
		check(
			'trampas_colocacion',
			sql`${t.colocacion} IN ('por-colocar','colocada','comprobada','degradada','retirando')`
		),
		index('trampas_destino').on(t.destino),
		index('trampas_senal_trampa')
			.on(t.senalTrampa)
			.where(sql`${t.senalTrampa} IS NOT NULL`)
	]
);

export const eventos = pgTable(
	'eventos',
	{
		id: uuid('id').primaryKey(),
		sensor: text('sensor')
			.notNull()
			.references(() => sensores.id),
		linea: text('linea').notNull(),
		hash: text('hash').notNull(),
		/* Copias de la línea, para filtrar. Origen y detalle los escribió el atacante. */
		cuando: timestamp('cuando', { withTimezone: true }).notNull(),
		trampa: text('trampa').notNull(),
		modulo: text('modulo').notNull(),
		tipo: text('tipo').notNull(),
		accion: text('accion').notNull(),
		severidad: text('severidad', { enum: ['baja', 'media', 'alta', 'critica'] }).notNull(),
		ip: text('ip'),
		usuario: text('usuario'),
		conexionEstablecida: boolean('conexion_establecida').notNull(),
		/*
		 * ANTES de la 0063: la contraseña que probó el atacante, en claro. Ya no se
		 * escribe: la 0063 la cifra (credenciales-protegidas.ts) y la deja en null. Se
		 * queda la columna para volver atrás sin perder nada; se quitará más adelante.
		 */
		contrasena: text('contrasena'),
		/*
		 * Las credenciales del evento (la contraseña y los campos de credencial de su
		 * detalle, que en la línea van enmascarados), en un sobre AES-256-GCM con una
		 * clave derivada de CLAVE_SECRETOS y ligado a su hash. Solo se abre con el
		 * permiso ver-credenciales, y queda en la auditoría.
		 */
		credencial: text('credencial'),
		/* HMAC de la contraseña con otra clave derivada: agrupa y busca sin descifrar. */
		contrasenaHuella: text('contrasena_huella'),
		/* La contraseña enmascarada (P*****d1), lo que se enseña sin permiso. */
		contrasenaMascara: text('contrasena_mascara'),
		/*
		 * Por qué este evento es una alerta (p. ej., la contraseña lleva el nombre
		 * de la empresa). Con alerta, severidad sube a crítica; la línea firmada
		 * no se toca, conserva la severidad que puso el sensor.
		 */
		alerta: text('alerta'),
		recibido: timestamp('recibido', { withTimezone: true }).notNull().defaultNow(),
		/*
		 * Lo ha provocado quien pulsó «Probar» (§8.3): comprueba la trampa y se
		 * ve como los demás, con su etiqueta, pero no es un ataque. No pasa al
		 * motor de respuesta, no da alerta y no se comparte como indicador. La
		 * línea firmada no se toca. La consola anterior no la escribe: false.
		 */
		prueba: boolean('prueba').notNull().default(false),
		/*
		 * De las pruebas, la del canario (canario.ts): la comprobación de punta a punta que
		 * hace la consola sola, cada pocas horas. Se guarda como las demás pruebas, pero no
		 * sale en la lista de eventos salvo que se pida: ahí sería ruido. La consola anterior
		 * no la escribe: false.
		 */
		canario: boolean('canario').notNull().default(false),
		/*
		 * Lo que suma este evento a su origen para abrir un incidente
		 * (incidentes-motor.ts): los puntos de su acción según su trampa,
		 * multiplicados por su ubicación. Los de antes, 0.
		 */
		puntos: integer('puntos').notNull().default(0),
		/*
		 * Lo pidió un escáner conocido: el id de su proveedor ($lib/escaner.ts). Solo lo pone
		 * el clasificador (escaneres.ts), por la IP de la conexión. Se guarda y se ve con su
		 * etiqueta, pero no es un ataque: no abre incidente, no pasa a Respuesta ni a las
		 * salidas, no entra en los recuentos del perfil de esa IP y no se comparte. La línea
		 * firmada no se toca. La consola anterior no la escribe: null.
		 */
		escaner: text('escaner'),
		/*
		 * Lo que esta trampa le costó al atacante en este evento, según los campos que
		 * declara su manifiesto (eventos.coste; coste.ts): el tiempo que le retuvo en
		 * una sesión entera y los bytes que le mandó. Se suman por incidente. La
		 * consola anterior no lo escribe: null.
		 */
		retenidoMs: bigint('retenido_ms', { mode: 'number' }),
		bytesEnviados: bigint('bytes_enviados', { mode: 'number' }),
		/*
		 * Lo apartó la consola al recibirlo (origenes.ts, sinConocidos): «pentest», llegó
		 * dentro de una ventana de modo pentest; «conocido», de un origen conocido. No
		 * avisa ni abre incidente; en el contrato v1 sale como expected_test o benign_infra.
		 * Es un hecho de la recepción, aparte del triaje (que una persona puede cambiar). La
		 * consola anterior no lo escribe: null.
		 */
		apartado: text('apartado', { enum: ['pentest', 'conocido'] }),
		/*
		 * Quién hay al otro lado ($lib/atacante.ts, de quienEs): la clase (ia, ataque,
		 * barrido, programa, persona, navegador) y el nombre (ARTEX, sqlmap…). Se calcula al
		 * recibir, del detalle, que escribió el atacante: es una pista, no una prueba. Sirve
		 * para contar los agentes de IA y filtrar la lista. La línea firmada no se toca. Nulo:
		 * no se reconoce, o es de antes de la 0076 (entonces se calcula al leer).
		 */
		atacanteClase: text('atacante_clase'),
		atacante: text('atacante')
	},
	(t) => [
		uniqueIndex('eventos_hash').on(t.hash),
		/* Los agentes de IA de Inicio y el filtro por atacante: pocas filas, solo las de IA. */
		index('eventos_atacante_ia')
			.on(t.atacante, t.cuando)
			.where(sql`${t.atacanteClase} = 'ia'`),
		/*
		 * Lleva dentro (INCLUDE, migración 0091) las columnas que agrupan las ventanas por
		 * fecha (Inicio, Trampas, mapa…): así no se lee la tabla, cuyas filas llevan la
		 * línea cruda. Un día de eventos pasa de 137 MB de disco a 9. Drizzle no sabe
		 * declarar INCLUDE: si se regenera este índice, hay que volver a ponérselo a mano.
		 */
		index('eventos_cuando').on(t.cuando),
		index('eventos_trampa').on(t.trampa),
		index('eventos_contrasena_huella')
			.on(t.contrasenaHuella)
			.where(sql`${t.contrasenaHuella} is not null`),
		index('eventos_ip').on(t.ip),
		/* El perfil de una IP (perfilDeIp) pide sus eventos por fecha: (ip, cuando) hace el ORDER BY … LIMIT sin ordenar todo el rango. */
		index('eventos_ip_cuando').on(t.ip, t.cuando),
		/* Incidentes (incidentes.ts) agrupa y abre la línea de tiempo por usuario. */
		index('eventos_usuario').on(t.usuario),
		/* El perfil de un usuario (perfilDeUsuario) pide sus eventos por fecha, como el de IP. */
		index('eventos_usuario_cuando').on(t.usuario, t.cuando),
		/* El borrado por plazo de conservación (conservacion.ts) va por «recibido». */
		index('eventos_recibido').on(t.recibido),
		/* Lo apartado se cuenta y se filtra por proveedor, y es muy poco: solo esas filas. */
		index('eventos_escaner')
			.on(t.escaner, t.recibido)
			.where(sql`${t.escaner} is not null`)
	]
);

/*
 * Incidentes (incidentes.ts): una fila por origen (IP o usuario) con las cifras de
 * todos sus eventos que cuentan (ni pruebas ni escáneres). Antes se agrupaba la tabla
 * de eventos entera en cada carga: con 128 000 eventos al día, 40 s y el pool lleno.
 *
 * La mantiene Postgres, no el código (migración 0091): un trigger suma cada evento
 * nuevo, y si uno cambia o se borra (pruebas, orígenes conocidos, conservación) marca
 * su origen como «sucio»; la tarea «incidentes-resumen» lo recalcula desde los eventos
 * con sd_recalcular_incidente(). Hasta entonces, las cifras pueden ir un poco atrás.
 */
export const incidentesOrigen = pgTable(
	'incidentes_origen',
	{
		por: text('por', { enum: ['ip', 'usuario'] }).notNull(),
		valor: text('valor').notNull(),
		eventos: integer('eventos').notNull().default(0),
		trampas: text('trampas')
			.array()
			.notNull()
			.default(sql`'{}'::text[]`),
		sensores: text('sensores')
			.array()
			.notNull()
			.default(sql`'{}'::text[]`),
		primera: timestamp('primera', { withTimezone: true }),
		ultima: timestamp('ultima', { withTimezone: true }),
		/* 0 baja, 1 media, 2 alta, 3 crítica: la peor de sus eventos. */
		rango: smallint('rango').notNull().default(0),
		alerta: text('alerta'),
		retenidoMs: bigint('retenido_ms', { mode: 'number' }).notNull().default(0),
		bytesEnviados: bigint('bytes_enviados', { mode: 'number' }).notNull().default(0),
		sucio: boolean('sucio').notNull().default(false)
	},
	(t) => [
		primaryKey({ columns: [t.por, t.valor] }),
		index('incidentes_origen_sucio')
			.on(t.por, t.valor)
			.where(sql`${t.sucio}`)
	]
);

/*
 * «Probar» una trampa (docs/diseno/modulo-despliegue.md §8.3, §9.2): una
 * ventana de unos minutos en la que cuenta como prueba un evento de la
 * trampa, o de la trampa que recibe su señal si la activa, recibido (reloj
 * de la consola) entre «desde» y «hasta» más 2 minutos, que cumpla «marca»
 * o, si la prueba no tiene, venga de una de sus «ips». «evento» es el primero
 * que llegó.
 *
 * «marca» se guarda ya rellena con los valores reales y el nonce: así la
 * entrega de eventos no vuelve a leer el catálogo y un cambio del módulo a
 * mitad de prueba no cambia lo que se espera. Se borran con su trampa.
 */
export const pruebas = pgTable(
	'pruebas',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		trampa: text('trampa')
			.notNull()
			.references(() => trampas.id, { onDelete: 'cascade' }),
		/* 8 caracteres [a-z0-9]: lo que hace única esta prueba en sus pasos y en su marca. */
		nonce: text('nonce').notNull(),
		/*
		 * La primera de «ips». Es lo que lee una consola anterior a «ips»: se
		 * sigue escribiendo para que esa consola reconozca la prueba si el nodo
		 * vuelve atrás tras actualizarse.
		 */
		ip: text('ip'),
		/*
		 * Sin marca, las IPs de las que puede venir su evento: la que dice quien
		 * prueba o, en «Prueba mi detección», las que puede llevar el toque desde
		 * el nodo (prueba-deteccion.ts). Nula en las de una consola anterior, que
		 * solo tienen «ip».
		 */
		ips: text('ips').array(),
		marca: jsonb('marca').$type<Marca>(),
		desde: timestamp('desde', { withTimezone: true }).notNull().defaultNow(),
		hasta: timestamp('hasta', { withTimezone: true }).notNull(),
		evento: uuid('evento'),
		quien: text('quien').notNull()
	},
	(t) => [index('pruebas_abiertas').on(t.trampa, t.hasta)]
);

/*
 * Las conexiones de prueba de «Prueba mi detección» que hace el sensor
 * (toques.ts): se le dan una vez, con su plan, y cuenta cómo han ido. Lo que
 * dice que un evento es de la prueba es el código que el sensor pone en él (la
 * marca de la prueba), no estas filas.
 */
export const toques = pgTable(
	'toques',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		prueba: uuid('prueba')
			.notNull()
			.references(() => pruebas.id, { onDelete: 'cascade' }),
		sensor: text('sensor')
			.notNull()
			.references(() => sensores.id, { onDelete: 'cascade' }),
		trampa: text('trampa').notNull(),
		direccion: text('direccion').notNull(),
		puerto: integer('puerto').notNull(),
		codigo: text('codigo').notNull(),
		/* Las IPs de su máquina con las que puede llegar a la trampa. */
		ips: text('ips').array().notNull(),
		pedido: timestamp('pedido', { withTimezone: true }).notNull().defaultNow(),
		/* Cuándo se le dio al sensor. Nulo: aún no ha pedido su plan. */
		entregado: timestamp('entregado', { withTimezone: true }),
		/* Cómo fue: nulo hasta que lo cuenta. */
		ok: boolean('ok'),
		detalle: text('detalle')
	},
	(t) => [
		index('toques_pendientes')
			.on(t.sensor)
			.where(sql`${t.entregado} IS NULL`)
	]
);

/*
 * Las balizas (H22 Word, H23 Excel, H24 PDF, y las de nube de la tanda de
 * conectores, H28–H31): un token por honeycosa que la ata al receptor de
 * balizas que la enciende (docs/diseno/receptor-baliza.md). Al dar de alta
 * la honeycosa sobre un nodo con receptor se acuña el documento con la URL
 * del sensor del cliente (http(s)://<dirección>:<puerto>/b/<token>) y se
 * guarda aquí el token, su URL y el fichero acuñado para descargarlo; las
 * de nube (clase «webhook», «acs» o «enlace») solo acuñan el token y su
 * URL: el cebo es una clave, una app o una línea de CSS, no un documento.
 * Cuando llega un evento accion:baliza con ese token, la consola lo
 * atribuye a esta honeycosa y la da por comprobada; un token que no está
 * aquí se descarta sin tocar nada.
 *
 * Tabla nueva y sin que nadie más la referencie: la consola anterior, a la
 * que vuelve el actualizador sin restaurar la base de datos, ni la ve, y
 * sigue dando de alta y retirando honeycosas de fichero como siempre (sin
 * baliza, que es lo que hacía). La columna «clase» y el nullable de los
 * campos de fichero la respetan igual: las INSERT de esa consola no la
 * mencionan y caen en el DEFAULT «documento», y siempre traen los cuatro
 * campos de fichero (módulo-despliegue.md, regla de compatibilidad).
 * Se borra con su honeycosa (cascade).
 */
export const balizas = pgTable(
	'balizas',
	{
		/* El identificador aleatorio de la baliza (>= 22 caracteres base64url). */
		token: text('token').primaryKey(),
		/*
		 * La clase de baliza (§2.5 de la ronda conectores-tanda1): «documento»
		 * lleva el cebo acuñado (H22–H24); «webhook» (H28, H29), «acs» (H31) y
		 * «enlace» (H30, el píxel) son las de nube, que solo siembran la URL.
		 */
		clase: text('clase').notNull().default('documento'),
		/* La honeycosa dueña del token. Una honeycosa, un token. */
		trampa: text('trampa')
			.notNull()
			.references(() => trampas.id, { onDelete: 'cascade' }),
		/* El destino donde se deja el cebo (hoy, el documento). */
		destino: text('destino').references(() => destinos.id, { onDelete: 'set null' }),
		/* El sensor con el receptor que recibe sus balizas (puede no ser el del destino). */
		sensor: text('sensor')
			.notNull()
			.references(() => sensores.id),
		/* La trampa receptor-balizas que la enciende, para rehacer su URL. */
		receptor: text('receptor').references((): AnyPgColumn => trampas.id, {
			onDelete: 'set null'
		}),
		/* La URL de baliza sembrada en el cebo. */
		url: text('url').notNull(),
		/*
		 * La segunda URL del documento, la del relé, cuando lleva también la del
		 * receptor de la red (en url): una apertura puede dar dos señales y solo vale una
		 * (docs/diseno/rele-balizas.md). Nula en todas las demás, también las de antes.
		 */
		urlRele: text('url_rele'),
		/*
		 * El documento acuñado (base64) para descargarlo, con su nombre y su
		 * tipo: solo las de clase «documento».
		 */
		fichero: text('fichero'),
		nombre: text('nombre'),
		tipo: text('tipo'),
		sha256: text('sha256'),
		/* El nonce de la prueba «Probar» en curso (un solo uso), su ventana y cuándo se gastó. */
		nonce: text('nonce'),
		nonceHasta: timestamp('nonce_hasta', { withTimezone: true }),
		nonceUsado: timestamp('nonce_usado', { withTimezone: true }),
		/* Clase «vigia»: el último «sigo vivo» de la tarea del servidor vigilado. */
		ultimoVivo: timestamp('ultimo_vivo', { withTimezone: true }),
		/*
		 * Clase «vigia» (EVT-1): la clave con que la tarea del servidor vigilado firma sus
		 * avisos, cifrada con la del nodo (secretos.ts, contexto «baliza:<token>»). Va en la
		 * configuración de la tarea, nunca en la URL. Nula en las de antes y en las demás clases.
		 */
		clave: text('clave'),
		/*
		 * Si un aviso sin firma buena va a la cuarentena: desde el alta en las que nacen con
		 * clave; en las de antes que la reciben al repetir sus pasos, desde su primer aviso
		 * firmado (hasta entonces la tarea vieja sigue avisando sin firmar).
		 */
		firmaExigida: boolean('firma_exigida').notNull().default(false),
		/*
		 * La rotación de una trampa a mano (D7, docs/diseno/inventario-colocaciones.md): nula
		 * en la baliza vigente, la única que ve el resto de la consola; «nueva», la acuñada para
		 * sustituirla mientras el cliente no confirma el cambio; «anterior», la sustituida, que
		 * sigue avisando hasta «retirar_el» (su gracia) y entonces se borra. Las dos se
		 * reconocen por su token como cualquier otra.
		 */
		rotacion: text('rotacion', { enum: ['nueva', 'anterior'] }),
		retirarEl: timestamp('retirar_el', { withTimezone: true }),
		creado: creado()
	},
	(t) => [
		/* Una vigente por trampa; y como mucho una nueva y una anterior. */
		uniqueIndex('balizas_trampa')
			.on(t.trampa)
			.where(sql`${t.rotacion} IS NULL`),
		uniqueIndex('balizas_trampa_rotacion')
			.on(t.trampa, t.rotacion)
			.where(sql`${t.rotacion} IS NOT NULL`),
		check('balizas_rotacion', sql`${t.rotacion} IS NULL OR ${t.rotacion} IN ('nueva','anterior')`),
		index('balizas_sensor').on(t.sensor)
	]
);

export const ESTADOS_COLOCACION = [
	'pendiente',
	'colocada',
	'retirando',
	'retirada',
	'sustituida',
	'perdida'
] as const;
export type EstadoColocacion = (typeof ESTADOS_COLOCACION)[number];

/* Lo que identifica la copia en el sistema donde está (hoy, un driveItem de Graph). */
export type ReferenciaColocacion = {
	sitio?: string;
	unidad?: string;
	elemento?: string;
	/* El cTag con que se subió: retirar o rotar solo si el contenido sigue siendo el nuestro. */
	ctag?: string;
	web?: string;
	/*
	 * intune@1: el script de plataforma creado en Intune, el grupo de Entra al que se asignó
	 * (id y nombre), el sha256 del script de colocar y, al retirar, cuándo se cambió por el
	 * de limpieza (ISO): pasado el plazo de la conexión, se borra.
	 */
	script?: string;
	grupo?: string;
	grupoNombre?: string;
	sha256Script?: string;
	limpieza?: string;
};

/*
 * El inventario de colocaciones (D7): una fila por cada copia de un cebo que se
 * ha puesto en algún sitio —un documento en una carpeta, en SharePoint o en
 * OneDrive, una credencial en un servidor—, con su ruta exacta, la versión de la
 * plantilla con que se acuñó, cuándo se sembró, su estado y su retirada.
 *
 * Es historia: sobrevive a su trampa (ON DELETE SET NULL) y guarda copia del
 * nombre, el módulo y el destino para seguir diciendo qué hubo y dónde. Rotar
 * deja la fila vieja «sustituida» y abre otra que la nombra en «sustituye».
 * La política (caduca, rotar_dias) es de la trampa: aquí van los hechos.
 *
 * Tabla nueva: la consola anterior, tras una vuelta atrás, ni la ve; al borrar
 * una trampa sus filas se quedan con trampa nula, que se enseña como retirada.
 */
export const colocaciones = pgTable(
	'colocaciones',
	{
		/* placement_id: «col-» y 16 caracteres base32. */
		id: text('id').primaryKey(),
		trampa: text('trampa').references(() => trampas.id, { onDelete: 'set null' }),
		trampaNombre: text('trampa_nombre').notNull(),
		modulo: text('modulo').notNull(),
		destino: text('destino').references(() => destinos.id, { onDelete: 'set null' }),
		destinoNombre: text('destino_nombre'),
		/* El token de su baliza, si lleva (sin clave: la baliza se va con la trampa). */
		baliza: text('baliza'),
		via: text('via').notNull(),
		ejecutor: text('ejecutor').notNull(),
		/* La ruta exacta: la carpeta y el nombre, o la URL del fichero en SharePoint. */
		ubicacion: text('ubicacion').notNull(),
		referencia: jsonb('referencia').$type<ReferenciaColocacion>(),
		/* «modulo@versionModulo» con que se acuñó; nula en las de antes del inventario. */
		plantillaVersion: text('plantilla_version'),
		/* El sha256 de lo colocado (el documento acuñado), si se sabe. */
		sha256: text('sha256'),
		estado: text('estado', { enum: ESTADOS_COLOCACION }).notNull().default('pendiente'),
		/* Por qué está como está (código, como colocacion_motivo). */
		motivo: text('motivo'),
		sembrada: timestamp('sembrada', { withTimezone: true }),
		/* La última vez que se comprobó que seguía ahí (por inventario, en las de conector). */
		vista: timestamp('vista', { withTimezone: true }),
		/*
		 * La última vez que un conector fue a mirar, estuviera o no: da el ritmo con que se
		 * recomprueba una colocación «Missing» (en `vista` queda cuándo se la vio por última vez).
		 */
		mirada: timestamp('mirada', { withTimezone: true }),
		sustituye: text('sustituye'),
		retirada: timestamp('retirada', { withTimezone: true }),
		/* manual, caducada, rotada, trampa-retirada, rotacion-cancelada. */
		retiradaPor: text('retirada_por'),
		/*
		 * La rotación de una trampa a mano (D7): en la colocación nueva, los pasos que la
		 * ponen en lugar de la que sustituye (con la baliza nueva), hasta cuándo sigue
		 * avisando el token de la anterior una vez confirmada, y quién la confirmó
		 * («usuario», con «Ya la he sustituido»; «senal», el primer aviso del token nuevo).
		 */
		pasos: jsonb('pasos').$type<PasosGenerados>(),
		graciaHasta: timestamp('gracia_hasta', { withTimezone: true }),
		confirmadaPor: text('confirmada_por', { enum: ['usuario', 'senal'] }),
		creado: creado()
	},
	(t) => [
		check(
			'colocaciones_estado',
			sql`${t.estado} IN ('pendiente','colocada','retirando','retirada','sustituida','perdida')`
		),
		index('colocaciones_trampa').on(t.trampa),
		index('colocaciones_destino').on(t.destino)
	]
);

/*
 * Los nonces de los avisos firmados de los vigías ya recibidos (EVT-1): un aviso con
 * firma buena que repite el nonce de otro de su baliza es una copia y va a la
 * cuarentena. La hora es la que firmó la tarea; se borran a la semana de ella.
 */
export const noncesVigia = pgTable(
	'nonces_vigia',
	{
		token: text('token')
			.notNull()
			.references(() => balizas.token, { onDelete: 'cascade' }),
		nonce: text('nonce').notNull(),
		hora: timestamp('hora', { withTimezone: true }).notNull()
	},
	(t) => [
		primaryKey({ columns: [t.token, t.nonce] }),
		index('nonces_vigia_hora').on(t.token, t.hora)
	]
);

/*
 * Cada evento que activa una trampa cuya señal es otra (§8.5, paso 13): un
 * evento puede activar más de una (dos marcas solapadas que dejó una vuelta
 * atrás) y cada una tiene que poder decir dónde se usó lo sembrado. Sin
 * clave hacia trampas: un evento es historia y sobrevive a la trampa que
 * activó. Un evento solo se borra al pasar su plazo de conservación, y se
 * lleva sus activaciones (conservacion.ts).
 */
export const activaciones = pgTable(
	'activaciones',
	{
		evento: uuid('evento')
			.notNull()
			.references(() => eventos.id),
		trampa: text('trampa').notNull(),
		recibido: timestamp('recibido', { withTimezone: true }).notNull()
	},
	(t) => [
		primaryKey({ columns: [t.evento, t.trampa] }),
		index('activaciones_trampa').on(t.trampa, t.recibido)
	]
);

export type ModoRespuesta = 'automatica' | 'aprobacion' | 'simulacion';

/*
 * Lo que un sensor entregó y no pudo guardarse como evento: una línea
 * ilegible, que no cumple el contrato, de una trampa retirada o de otro
 * sensor, o que repite un evento ya recibido. Se guarda con su hash y el
 * motivo, y la entrega sigue: una línea mala nunca deja al sensor parado, y
 * la cadena se puede seguir verificando juntando eventos y cuarentena.
 */
export const cuarentena = pgTable(
	'cuarentena',
	{
		id: bigserial('id', { mode: 'number' }).primaryKey(),
		sensor: text('sensor')
			.notNull()
			.references(() => sensores.id),
		hash: text('hash').notNull(),
		/* El de la línea, si se pudo leer: para recomponer la cadena. */
		hashAnterior: text('hash_anterior'),
		linea: text('linea').notNull(),
		motivo: text('motivo').notNull(),
		/*
		 * Un evento ya recibido que vuelve igual salvo su sitio en la cadena (otro
		 * hashAnterior): el sensor volvió a leer una línea de su trampa (sensor.ts,
		 * mismoSalvoCadena). Se guarda como lo demás, porque es un eslabón de la
		 * cadena, pero no es una anomalía: no deja al sensor degradado.
		 */
		duplicado: boolean('duplicado').notNull().default(false),
		recibido: timestamp('recibido', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [
		uniqueIndex('cuarentena_hash').on(t.hash),
		index('cuarentena_sensor').on(t.sensor),
		/*
		 * Inicio y Sensores cuentan la cuarentena por sensor (gestion.ts): sin este índice,
		 * cada carga recorría la tabla entera. En KEBAPS, 240 000 filas y 560 MB: 4,5 s;
		 * con él, 0,2 s (lectura solo del índice).
		 */
		index('cuarentena_sensor_duplicado').on(t.sensor, t.duplicado),
		index('cuarentena_recibido').on(t.recibido)
	]
);

/*
 * Una línea que no continúa la cadena del sensor (estado perdido, base de
 * datos restaurada, o alguien borrando eventos). Se anota aquí y se sigue
 * recibiendo desde ella: queda la prueba de la ruptura, y la consola no se
 * queda ciega.
 */
export const rupturas = pgTable('rupturas', {
	id: bigserial('id', { mode: 'number' }).primaryKey(),
	sensor: text('sensor')
		.notNull()
		.references(() => sensores.id),
	esperado: text('esperado').notNull(),
	recibido: text('recibido').notNull(),
	hash: text('hash').notNull(),
	cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow()
});

export const reglas = pgTable('reglas', {
	id: text('id').primaryKey(),
	nombre: text('nombre').notNull(),
	severidadMinima: text('severidad_minima', {
		enum: ['baja', 'media', 'alta', 'critica']
	}).notNull(),
	/* null: todas las trampas. */
	trampas: jsonb('trampas').$type<string[] | null>(),
	/* null: todos los entornos; si no, solo los eventos de trampas de estos entornos (lib/entorno.ts). */
	entornos: jsonb('entornos').$type<string[] | null>(),
	respuestas: jsonb('respuestas').$type<{ modulo: string; modo: ModoRespuesta }[]>().notNull(),
	activa: boolean('activa').notNull().default(true),
	creado: creado()
});

export const aprobaciones = pgTable('aprobaciones', {
	id: uuid('id').primaryKey().defaultRandom(),
	regla: text('regla')
		.notNull()
		.references(() => reglas.id),
	respuesta: text('respuesta').notNull(),
	objetivo: text('objetivo').notNull(),
	evento: uuid('evento')
		.notNull()
		.references(() => eventos.id),
	estado: text('estado', { enum: ['pendiente', 'aprobada', 'rechazada'] })
		.notNull()
		.default('pendiente'),
	decididoPor: text('decidido_por'),
	decididoEn: timestamp('decidido_en', { withTimezone: true }),
	creado: creado()
});

/*
 * Cada intento de respuesta, salga como salga: ejecutada, fallida, bloqueada
 * por una guarda, simulada o a la espera de aprobación. Es lo que permite
 * responder "¿por qué se bloqueó esta IP?" o "¿por qué no se bloqueó?".
 */
export const ejecuciones = pgTable(
	'ejecuciones',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		evento: uuid('evento')
			.notNull()
			.references(() => eventos.id),
		regla: text('regla')
			.notNull()
			.references(() => reglas.id),
		respuesta: text('respuesta').notNull(),
		modo: text('modo', { enum: ['automatica', 'aprobacion', 'simulacion'] }).notNull(),
		objetivo: text('objetivo').notNull(),
		estado: text('estado', {
			enum: ['ejecutada', 'fallida', 'bloqueada', 'simulada', 'pendiente-aprobacion']
		}).notNull(),
		/* Qué guarda la paró, qué devolvió el ejecutor. Nunca secretos. */
		motivo: text('motivo'),
		aprobacion: uuid('aprobacion').references(() => aprobaciones.id),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow(),
		/*
		 * Cuándo y quién la deshizo desde la consola (respuesta/deshacer.ts). El estado
		 * se queda en «ejecutada»: se hizo, y luego se quitó.
		 */
		retirada: timestamp('retirada', { withTimezone: true }),
		retiradaPor: text('retirada_por')
	},
	(t) => [index('ejecuciones_objetivo').on(t.objetivo, t.regla, t.cuando)]
);

/*
 * Configuración de cada respuesta en este nodo: sus parámetros (validados
 * contra el manifiesto) y sus secretos, cifrados con la clave del nodo. Los
 * secretos no salen nunca de aquí.
 */
/*
 * Hasta cuándo dura un bloqueo, para los sistemas donde no se puede anotar junto
 * a él: una ubicación con nombre de Entra solo guarda rangos, sin comentarios
 * (en un Fortigate o un NSG la fecha va en el propio objeto). Solo hay fila de
 * lo que ha puesto el nodo: lo que puso otra persona no caduca nunca.
 */
export const respuestasPlazos = pgTable(
	'respuestas_plazos',
	{
		modulo: text('modulo').notNull(),
		objetivo: text('objetivo').notNull(),
		caduca: timestamp('caduca', { withTimezone: true }).notNull()
	},
	(t) => [primaryKey({ columns: [t.modulo, t.objetivo] })]
);

export const respuestasConfig = pgTable('respuestas_config', {
	modulo: text('modulo').primaryKey(),
	parametros: jsonb('parametros').$type<Record<string, unknown>>().notNull().default({}),
	secretosCifrados: text('secretos_cifrados'),
	/*
	 * Si el cliente ha activado este módulo. El motor solo ofrece y ejecuta un
	 * módulo con activa=true (sus credenciales completas se exigen al guardar):
	 * sin activar, no actúa (falla cerrado). Aditiva y con DEFAULT: la consola
	 * anterior, que ni la lee ni la escribe, cae en false y sigue igual.
	 */
	activa: boolean('activa').notNull().default(false),
	actualizado: timestamp('actualizado', { withTimezone: true }).notNull().defaultNow()
});

export const listas = pgTable(
	'listas',
	{
		id: bigserial('id', { mode: 'number' }).primaryKey(),
		valor: text('valor').notNull(),
		clase: text('clase', { enum: ['ip', 'red', 'dominio', 'hash', 'usuario'] }).notNull(),
		lista: text('lista', { enum: ['negra', 'blanca'] }).notNull(),
		ambito: text('ambito', { enum: ['local', 'global'] }).notNull(),
		motivo: text('motivo').notNull(),
		caduca: timestamp('caduca', { withTimezone: true }),
		quien: text('quien').notNull(),
		creado: creado()
	},
	(t) => [uniqueIndex('listas_unica').on(t.valor, t.lista, t.ambito)]
);

/*
 * Lo que la lista común trae y aún no ha entrado en el EDL porque hoy ya entraron
 * todas las nuevas que caben (docs/diseno/frenos-del-nodo.md). Entra en días
 * siguientes si sigue en la lista. Tabla aparte a propósito: una consola anterior,
 * si el nodo vuelve atrás, no la lee y no mete nada de aquí en el EDL.
 */
export const listaComunEspera = pgTable('lista_comun_espera', {
	valor: text('valor').primaryKey(),
	motivo: text('motivo').notNull(),
	caduca: timestamp('caduca', { withTimezone: true }).notNull(),
	recibida: timestamp('recibida', { withTimezone: true }).notNull().defaultNow()
});

/* ---------------------------------------------------------------------------
 * Salidas: avisos y SIEM (docs/diseno/avisos-y-siem.md)
 *
 * Lo que sale del nodo hacia las herramientas del propio cliente (su SIEM, su
 * correo, Teams, Slack…), nunca hacia SeguridadSI. Cada salida tiene su cola
 * en salidas_cola, con tope: si su destino no responde, lo suyo espera ahí y
 * la recepción de eventos sigue igual.
 *
 * Tablas nuevas y sin claves hacia las de antes: la consola anterior, a la
 * que vuelve el actualizador sin restaurar la base de datos, ni las ve, y
 * sigue borrando trampas y sensores como siempre.
 * ------------------------------------------------------------------------- */

/*
 * Qué manda una salida. Los avisos de salud y los de Respuesta van todos o
 * ninguno: son pocos y del nodo entero. Va en jsonb: los campos nuevos son
 * opcionales y la consola anterior, que no los conoce, los ignora (sin
 * entornos manda de todas las ubicaciones, que es lo que hacía).
 */
export type ReglasSalida = {
	/* Los eventos de las trampas, con estos filtros. */
	eventos: boolean;
	severidadMinima: Severidad;
	/* null: todas las trampas, también las que se pongan después. */
	trampas: string[] | null;
	/* null: todas las acciones. */
	acciones: Accion[] | null;
	/*
	 * null o sin poner: de cualquier ubicación. Si no, solo los eventos de
	 * trampas de estas ubicaciones (lib/entorno.ts: dentro, perimetro-web,
	 * aislada), las mismas que acotan las reglas de Respuesta.
	 */
	entornos?: string[] | null;
	/* Sensor sin latido, trampa caída o parada, cola de otra salida llena. */
	salud: boolean;
	/*
	 * Lo que hace Respuesta: contención ejecutada, simulada, pendiente de
	 * aprobación, fallida o parada por las guardas (respuesta/avisos.ts). Sin
	 * poner (una salida de antes de la casilla) cuenta como sí.
	 */
	respuesta?: boolean;
	/*
	 * Los incidentes (incidentes-motor.ts): uno al abrirse, sus novedades
	 * agrupadas y el resumen al cerrarse. Sin poner (una salida de antes de la
	 * casilla) cuenta como sí.
	 */
	incidentes?: boolean;
	/* El resumen de la semana, los lunes (resumen-semanal.ts). Sin poner, no. */
	resumenSemanal?: boolean;
	/*
	 * La auditoría de la consola (auditoria.*, salidas/auditoria.ts): entradas,
	 * cambios, emergencias y el sellado. Sin poner, sí en un SIEM y no en lo que
	 * lee una persona (quiereAuditoria, reglas.ts).
	 */
	auditoria?: boolean;
	/*
	 * Las credenciales que capturan las trampas, completas (descifradas al enviar).
	 * Sin poner, no: salen enmascaradas, como en la consola (credenciales-protegidas.ts).
	 */
	credenciales?: boolean;
};

/* Cada mensaje en cuanto se puede, o todos juntos cada N minutos. */
export type Agrupacion = { modo: 'inmediato' } | { modo: 'resumen'; minutos: number };

/*
 * Lo que una salida ha tenido que tirar en un episodio: porque su cola
 * estaba llena o porque su destino lo rechazó para siempre. Se le cuenta en
 * un aviso cuando vuelve a ir bien, y queda en la auditoría.
 */
export type Descartes = {
	total: number;
	llena: number;
	rechazados: number;
	porSeveridad: Partial<Record<Severidad, number>>;
	desde: string;
	hasta: string;
};

/* De cada secreto puesto: cuándo, quién y, si es largo, sus 4 últimos caracteres. Nunca el valor. */
export type InfoSecreto = { cuando: string; quien: string; final: string | null };

/* Un aviso tal como espera en la cola: el nodo se le añade al enviarlo. */
export type AvisoGuardado = {
	id: string;
	cuando: string;
	severidad: Severidad;
	/* salud.sensor-sin-latido, salud.trampa-caida, salida.cola-llena, salida.prueba, respuesta.ejecutada… */
	codigo: string;
	titulo: string;
	texto: string;
	/* respuesta: el id es la ejecución (o la aprobación) y el nombre, el de su regla. */
	sobre?: {
		/* nodo: algo del propio nodo (sus copias de seguridad, id «copias»). */
		tipo:
			| 'sensor'
			| 'trampa'
			| 'salida'
			| 'respuesta'
			| 'incidente'
			| 'pentest'
			| 'mantenimiento'
			| 'nodo';
		id: string;
		nombre: string;
	};
	/*
	 * De dónde viene, para el alcance por niveles (lib/alcance.ts), cuando no lo
	 * dice «sobre»: los honeypots que toca. No va a los SIEM: es solo para repartir.
	 */
	origen?: { trampas?: string[]; sensor?: string };
	/* El problema del que avisó antes se ha resuelto. */
	resuelto?: boolean;
	/* Datos que acompañan al aviso (p. ej. el resumen de lo descartado). */
	datos?: Record<string, unknown>;
};

export const salidas = pgTable('salidas', {
	id: uuid('id').primaryKey().defaultRandom(),
	/* prueba, syslog, webhook, correo… Contrato abierto: se valida en TypeScript, no con un CHECK. */
	tipo: text('tipo').notNull(),
	nombre: text('nombre').notNull(),
	activa: boolean('activa').notNull().default(true),
	/* Lo que no es secreto, validado contra los parámetros de su canal. */
	configuracion: jsonb('configuracion').$type<Record<string, unknown>>().notNull().default({}),
	/*
	 * Sus secretos (un objeto id → valor), cifrados con AES-256-GCM con la
	 * clave del nodo (CLAVE_SECRETOS, que no sale de su .env) y ligados a esta
	 * salida (secretos.ts). Sin la clave con que se cifraron, la salida pide
	 * que se vuelvan a poner.
	 */
	secretosCifrados: text('secretos_cifrados'),
	secretosInfo: jsonb('secretos_info').$type<Record<string, InfoSecreto>>().notNull().default({}),
	reglas: jsonb('reglas').$type<ReglasSalida>().notNull(),
	agrupacion: jsonb('agrupacion').$type<Agrupacion>().notNull().default({ modo: 'inmediato' }),
	/* Filas como mucho en su cola: lo que pase se descarta, primero lo de menos severidad. */
	tope: integer('tope').notNull().default(10000),
	/* Estado, que escribe el trabajador (salidas/trabajador.ts). */
	ultimoEnvio: timestamp('ultimo_envio', { withTimezone: true }),
	enviados: bigint('enviados', { mode: 'number' }).notNull().default(0),
	/* Sin secretos: se tapan antes de guardarlo. */
	ultimoError: text('ultimo_error'),
	ultimoErrorCuando: timestamp('ultimo_error_cuando', { withTimezone: true }),
	fallosSeguidos: integer('fallos_seguidos').notNull().default(0),
	/* Tras un fallo, no se vuelve a intentar hasta entonces (espera creciente). */
	siguienteIntento: timestamp('siguiente_intento', { withTimezone: true }),
	/* Quién la está atendiendo: un trabajador a la vez, aunque hubiera dos consolas. */
	trabajandoHasta: timestamp('trabajando_hasta', { withTimezone: true }),
	/* El último id del lote que se está enviando: el recorte de la cola no lo toca. */
	enVuelo: bigint('en_vuelo', { mode: 'number' }),
	descartados: jsonb('descartados').$type<Descartes>(),
	ultimoDescarte: jsonb('ultimo_descarte').$type<Descartes>(),
	ultimaPrueba: jsonb('ultima_prueba').$type<{
		cuando: string;
		quien: string;
		ok: boolean;
		detalle: string | null;
	}>(),
	creado: creado(),
	actualizado: timestamp('actualizado', { withTimezone: true }).notNull().defaultNow()
});

/*
 * La cola de cada salida. Un evento no se copia: se apunta a su fila de
 * eventos (que nunca se borra) y se lee al enviarlo. Un aviso, que no tiene
 * fila, va entero. rango es la severidad como número (baja 0 … crítica 3)
 * para recortar por ella.
 */
export const salidasCola = pgTable(
	'salidas_cola',
	{
		id: bigserial('id', { mode: 'number' }).primaryKey(),
		salida: uuid('salida')
			.notNull()
			.references(() => salidas.id, { onDelete: 'cascade' }),
		evento: uuid('evento'),
		aviso: jsonb('aviso').$type<AvisoGuardado>(),
		severidad: text('severidad', { enum: ['baja', 'media', 'alta', 'critica'] }).notNull(),
		rango: smallint('rango').notNull(),
		creado: creado()
	},
	(t) => [
		index('salidas_cola_orden').on(t.salida, t.id),
		index('salidas_cola_recorte').on(t.salida, t.rango, t.id),
		/* Un evento entra una sola vez en cada salida. */
		uniqueIndex('salidas_cola_evento')
			.on(t.salida, t.evento)
			.where(sql`${t.evento} IS NOT NULL`),
		check('salidas_cola_contenido', sql`(${t.evento} IS NULL) <> (${t.aviso} IS NULL)`)
	]
);

/*
 * El alcance de cada salida por niveles (lib/alcance.ts): lo que un sensor o un
 * honeypot dice de un canal, sí o no. Solo hay fila si lo dice; heredar es no
 * tener fila. Sin claves a sensores ni a trampas, como el resto de estas tablas:
 * la consola anterior los borra sin más, y una fila huérfana no hace nada.
 */
export const salidasAlcance = pgTable(
	'salidas_alcance',
	{
		salida: uuid('salida')
			.notNull()
			.references(() => salidas.id, { onDelete: 'cascade' }),
		nivel: text('nivel', { enum: ['sensor', 'trampa'] }).notNull(),
		/* El id del sensor o del honeypot. */
		objeto: text('objeto').notNull(),
		envia: boolean('envia').notNull(),
		quien: text('quien'),
		cambiado: timestamp('cambiado', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [primaryKey({ columns: [t.salida, t.nivel, t.objeto] })]
);

/*
 * Los problemas de salud de los que ya se ha avisado (sensor:<id>,
 * trampa:<id>), para avisar solo al empezar y al acabar, también tras
 * reiniciar la consola.
 */
export const avisosSalud = pgTable('avisos_salud', {
	clave: text('clave').primaryKey(),
	codigo: text('codigo').notNull(),
	desde: timestamp('desde', { withTimezone: true }).notNull().defaultNow()
});

/*
 * La salud de cada sensor, una muestra por minuto (docs/diseno/salud.md): la
 * máquina (CPU, carga, memoria y disco, en bytes) y cómo está cada trampa
 * (en marcha, estado y reinicios). Para la pestaña «Health» y sus avisos; se
 * guarda 7 días (salud-maquina.ts, podarSalud). Solo números y estados.
 */
export type SaludTrampaMuestra = {
	id: string;
	enMarcha: boolean;
	estado: string;
	reinicios: number;
	desde?: string;
	/* El sistema mató alguno de sus contenedores por falta de memoria (OOMKilled). */
	sinMemoria?: boolean;
	/* Cuándo avisó el motor del último «oom» (RFC 3339), de los sensores que lo cuentan por eventos. */
	sinMemoriaDesde?: string;
};

/* Un trabajo del sensor (plan, despliegue, estado): segundos desde que salió bien y fallos seguidos. */
export type SaludProcesoMuestra = { hace: number; fallos: number };

export const saludMuestras = pgTable(
	'salud_muestras',
	{
		id: bigserial('id', { mode: 'number' }).primaryKey(),
		sensor: text('sensor')
			.notNull()
			.references(() => sensores.id, { onDelete: 'cascade' }),
		cuando: timestamp('cuando', { withTimezone: true }).notNull(),
		cpu: real('cpu'),
		carga1: real('carga1'),
		cpus: smallint('cpus'),
		memoriaTotal: bigint('memoria_total', { mode: 'number' }),
		memoriaLibre: bigint('memoria_libre', { mode: 'number' }),
		discoTotal: bigint('disco_total', { mode: 'number' }),
		discoLibre: bigint('disco_libre', { mode: 'number' }),
		trampas: jsonb('trampas').$type<SaludTrampaMuestra[]>().notNull().default([]),
		/*
		 * La tubería: bytes por entregar de su cola de salida, segundos sin
		 * quedar al día y si descarta por no caber; y cuánto va adelantado (+) o atrasado (−)
		 * su reloj frente al de la consola, en segundos.
		 */
		colaPendiente: bigint('cola_pendiente', { mode: 'number' }),
		colaSinEntregar: integer('cola_sin_entregar'),
		colaDescartando: boolean('cola_descartando'),
		reloj: integer('reloj'),
		/* Los trabajos del sensor (docs/diseno/salud.md, «Procesos»). Un sensor anterior no los manda. */
		procesos: jsonb('procesos').$type<Record<string, SaludProcesoMuestra>>()
	},
	(t) => [index('salud_muestras_sensor_cuando').on(t.sensor, t.cuando)]
);

/*
 * El canario (canario.ts, docs/diseno/salud.md): la última comprobación de punta a
 * punta de cada trampa que se puede tocar sola. «clave» es la de «Prueba mi detección»
 * (ok, no-llego, manual, no-se-puede, error); «fallos», cuántas veces seguidas no llegó
 * su evento. Se borra con su trampa.
 */
export const canario = pgTable('canario', {
	trampa: text('trampa')
		.primaryKey()
		.references(() => trampas.id, { onDelete: 'cascade' }),
	cuando: timestamp('cuando', { withTimezone: true }).notNull(),
	clave: text('clave').notNull(),
	texto: text('texto').notNull(),
	fallos: integer('fallos').notNull().default(0),
	/* La última vez que llegó, y lo que tardó en segundos. */
	ultimoOk: timestamp('ultimo_ok', { withTimezone: true }),
	segundos: integer('segundos')
});

/* Ajustes sueltos del nodo, como la compartición de indicadores. */
export const ajustes = pgTable('ajustes', {
	clave: text('clave').primaryKey(),
	valor: jsonb('valor').notNull()
});

/*
 * Enriquecimiento de la IP pública de origen (país, operador y reputación de
 * AbuseIPDB y GreyNoise), cacheado por IP con un TTL. Tabla nueva y sin claves
 * hacia las de antes: la consola anterior no la ve y sigue igual. Solo la
 * escribe quien abre el detalle de un evento (enriquecimiento.ts), nunca la
 * recepción de eventos.
 */
export const enriquecimientoIp = pgTable('enriquecimiento_ip', {
	ip: text('ip').primaryKey(),
	pais: text('pais'),
	operador: text('operador'),
	puntuacion: integer('puntuacion'),
	clasificacion: text('clasificacion'),
	totalInformes: integer('total_informes'),
	tor: boolean('tor').notNull().default(false),
	fuentes: jsonb('fuentes').$type<string[]>().notNull().default([]),
	crudo: jsonb('crudo').$type<Record<string, unknown>>().notNull().default({}),
	cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow()
});

/*
 * La caza en Microsoft Defender XDR (enriquecimiento-defender.ts, Cloud): cuántas veces aparece
 * una IP pública que tocó una trampa en los registros reales del cliente (advanced hunting por
 * Microsoft Graph), por tabla de Defender, en las `horas` anteriores a `cuando`. Una fila con
 * total 0 también vale: se buscó y no está. Es una caché: se rehace pasado su plazo y se borra
 * a los 7 días.
 */
export const cazaDefender = pgTable('caza_defender', {
	ip: text('ip').primaryKey(),
	cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow(),
	horas: integer('horas').notNull(),
	total: integer('total').notNull().default(0),
	tablas: jsonb('tablas').$type<Record<string, number>>().notNull().default({}),
	primero: timestamp('primero', { withTimezone: true }),
	ultimo: timestamp('ultimo', { withTimezone: true })
});

/*
 * Lo que el sensor sube de verdad de una visita a cowrie: el binario que
 * capturó la trampa, o el ttylog para repetir la sesión byte a byte. Cuelga del
 * evento que lo trajo y se va con él al caducar (ON DELETE CASCADE). HOY está
 * vacía: el sensor de cowrie solo sube cowrie.json (los eventos), no el
 * contenido de los ficheros ni el ttylog; esta tabla es donde aterrizará ese
 * contenido cuando se conecte ese tramo (captura-artefactos.ts). Mientras
 * tanto, la sesión se arma con lo que cowrie ya reporta (captura.ts).
 */
export const artefactos = pgTable(
	'artefactos',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		evento: uuid('evento')
			.notNull()
			.references(() => eventos.id, { onDelete: 'cascade' }),
		/* ttylog: la grabación de la terminal de una sesión (grabacion-sesiones.md). */
		tipo: text('tipo', { enum: ['descarga', 'escritura', 'ttylog'] }).notNull(),
		nombre: text('nombre'),
		sha256: text('sha256'),
		bytes: bigint('bytes', { mode: 'number' }),
		/* Dónde está la copia subida por el sensor; null mientras no haya copia. */
		ref: text('ref'),
		creado: creado()
	},
	(t) => [index('artefactos_evento').on(t.evento)]
);

/*
 * El triaje de un evento: la marca que le pone quien lo revisa (revisado,
 * falso positivo, interesante) y una nota. Es metadato del operador, aparte de
 * la línea firmada (que no se toca); se va con el evento al caducar (FK ON
 * DELETE CASCADE). Un triaje por evento (PK = evento).
 */
export const triaje = pgTable(
	'triaje',
	{
		evento: uuid('evento')
			.primaryKey()
			.references(() => eventos.id, { onDelete: 'cascade' }),
		estado: text('estado', {
			enum: ['revisado', 'falso-positivo', 'interesante']
		}).notNull(),
		nota: text('nota'),
		quien: text('quien').notNull(),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow(),
		/*
		 * Por dónde se puso (0071): «consola» (una persona con su sesión, o el propio
		 * nodo) o «api» (un token de escritura). Un falso positivo puesto por la API
		 * no aparta el evento de la inteligencia compartida (inteligencia.ts): eso
		 * solo lo decide una persona. La consola anterior escribe «consola».
		 */
		via: text('via', { enum: ['consola', 'api'] })
			.notNull()
			.default('consola')
	},
	(t) => [index('triaje_estado').on(t.estado)]
);

/*
 * Silenciar ruido: una IP o un rango (CIDR) que durante un tiempo no genera
 * avisos ni respuesta (el evento se sigue guardando y se ve en la consola).
 * Baja la fatiga de alertas con escáneres y fuentes conocidas. Es de pago (muda
 * los avisos/SIEM y el motor de respuesta, que lo son); la edición community no
 * la usa. El patrón se compara en memoria al recibir (salidas/silencios.ts).
 */
export const silencios = pgTable(
	'silencios',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		/* IP exacta o CIDR (IPv4 o IPv6). */
		patron: text('patron').notNull(),
		/*
		 * «Para siempre» es PARA_SIEMPRE (silencios.ts), una fecha del año 9999,
		 * y no un nulo: así una consola anterior lo sigue leyendo como uno que
		 * aún no ha vencido. Se quita a mano, como los demás.
		 */
		hasta: timestamp('hasta', { withTimezone: true }).notNull(),
		motivo: text('motivo'),
		quien: text('quien').notNull(),
		creado: creado()
	},
	(t) => [index('silencios_hasta').on(t.hasta)]
);

/*
 * Reglas de triaje automático (gratis): patrones que marcan solos los eventos
 * NUEVOS que casan, para que el operador no triaje a mano lo repetitivo (un
 * escáner conocido como falso positivo, una IP propia como revisada, un usuario
 * de pruebas…). Se aplican al recibir el evento (lib/server/triaje-auto.ts),
 * nunca al histórico (forward-only). Metadato del operador, aparte de la línea
 * firmada. Tabla nueva y sin que nadie más la referencie: la consola anterior,
 * a la que vuelve el actualizador sin restaurar la base de datos, ni la ve.
 */
export const reglasTriaje = pgTable(
	'reglas_triaje',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		/* Qué campo del evento mira la regla. */
		criterio: text('criterio', { enum: ['ip', 'usuario', 'comando', 'trampa'] }).notNull(),
		/*
		 * El patrón, según el criterio: una IP o un CIDR (ip), un texto a buscar
		 * (usuario exacto; comando, dentro de lo que tecleó o envió el atacante) o
		 * el id de una trampa (trampa).
		 */
		valor: text('valor').notNull(),
		/* Con qué estado se marca el evento que casa. */
		estado: text('estado', {
			enum: ['revisado', 'falso-positivo', 'interesante']
		}).notNull(),
		/* La nota que se le pone al triaje (opcional). */
		nota: text('nota'),
		activa: boolean('activa').notNull().default(true),
		quien: text('quien').notNull(),
		creado: creado()
	},
	(t) => [index('reglas_triaje_activa').on(t.activa)]
);

/*
 * La auditoría solo crece, y se puede comprobar (docs/diseno/auditoria-inmutable.md):
 *
 *   - Cada fila lleva el hash de la anterior y el suyo:
 *     hash = SHA-256(hash_anterior || auditoria_canonica(fila)). Los pone un
 *     trigger de la base (migración 0058) al insertar, no la aplicación: un
 *     INSERT de cualquier versión de la consola o de un script de la máquina
 *     entra encadenado. Lo que manda la aplicación en esas dos columnas se ignora.
 *   - UPDATE, DELETE y TRUNCATE fallan (REVOKE y un trigger que lo impide). Solo
 *     la purga por plazo (auditoria_purgar, del rol sugardaddy_purga) borra, y deja
 *     una fila «audit log purged» con hasta qué id y el hash de la última borrada.
 *   - Cada hora se sella la cabeza (auditoria_sellos, auditoria-cadena.ts).
 *
 * Se guarda 1 año o el plazo de los eventos (conservacion.ts).
 */
export const auditoria = pgTable(
	'auditoria',
	{
		id: bigserial('id', { mode: 'number' }).primaryKey(),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow(),
		quien: text('quien').notNull(),
		accion: text('accion').notNull(),
		detalle: jsonb('detalle').$type<Record<string, unknown>>().notNull().default({}),
		/* Los rellena el trigger auditoria_encadenar: nunca la aplicación. */
		hashAnterior: text('hash_anterior').notNull().default(''),
		hash: text('hash').notNull().default('')
	},
	(t) => [index('auditoria_cuando').on(t.cuando)]
);

/*
 * La cabeza de la cadena de la auditoría: una sola fila, que el trigger bloquea
 * para encadenar las inserciones de una en una (dos a la vez no pueden colgar
 * del mismo hash). Solo la escribe el trigger.
 */
export const auditoriaCabeza = pgTable('auditoria_cabeza', {
	id: smallint('id').primaryKey(),
	ultimo: bigint('ultimo', { mode: 'number' }).notNull().default(0),
	hash: text('hash').notNull()
});

/*
 * El sellado de cada hora: el hash de la cabeza de la auditoría firmado con la
 * clave del nodo (la Ed25519 del canal con el panel o, sin panel, un HMAC con
 * CLAVE_SECRETOS). Sale al SIEM del cliente (auditoria.sello) y en el latido:
 * quien borre o rehaga la cadena entera en la base no puede rehacer lo que ya
 * salió. Solo se sella si la cabeza ha cambiado.
 */
export const auditoriaSellos = pgTable('auditoria_sellos', {
	id: bigserial('id', { mode: 'number' }).primaryKey(),
	cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow(),
	/* El id y el hash de la fila de auditoría sellada. */
	hasta: bigint('hasta', { mode: 'number' }).notNull(),
	hash: text('hash').notNull(),
	/* ed25519 (con huella de la clave pública del nodo) o hmac-sha256. */
	algoritmo: text('algoritmo', { enum: ['ed25519', 'hmac-sha256'] }).notNull(),
	clave: text('clave'),
	firma: text('firma').notNull()
});

/*
 * Sesiones abiertas. La cookie solo lleva el id; todo lo demás está aquí, así
 * que cerrar una sesión (o todas las de alguien) surte efecto en la siguiente
 * petición. Los roles son los que traía el token de Entra al entrar.
 */
export const sesiones = pgTable('sesiones', {
	id: text('id').primaryKey(),
	oid: text('oid').notNull(),
	correo: text('correo').notNull(),
	nombre: text('nombre').notNull(),
	roles: jsonb('roles').$type<string[]>().notNull(),
	creada: creado(),
	ultimaActividad: timestamp('ultima_actividad', { withTimezone: true }).notNull().defaultNow(),
	cerrada: timestamp('cerrada', { withTimezone: true }),
	/* Técnico de SeguridadSI entrando con el acceso de soporte que abrió el cliente. */
	soporte: boolean('soporte').notNull().default(false),
	/*
	 * Con qué segundo factor se abrió (migración 0064): `passkey`, `totp`,
	 * `recuperacion` o `idp` (el proveedor de identidad dijo que hubo MFA). Nula:
	 * sin segundo factor comprobado por la consola (Entra, emergencia o soporte).
	 */
	factor: text('factor')
});

/*
 * Llaves de emergencia (FIDO2/WebAuthn) para entrar sin Entra ni internet.
 * Se guarda la clave pública de cada llave; la privada no sale nunca de ella.
 */
export const llavesEmergencia = pgTable('llaves_emergencia', {
	id: text('id').primaryKey(),
	clavePublica: text('clave_publica').notNull(),
	contador: integer('contador').notNull().default(0),
	nombre: text('nombre').notNull(),
	registradaPor: text('registrada_por').notNull(),
	creada: creado(),
	ultimoUso: timestamp('ultimo_uso', { withTimezone: true })
});

/*
 * Usuarios locales de la consola: para los nodos que entran con usuario y
 * contraseña del propio nodo, en vez de (o además de) Entra ID. Es el «login
 * local» (docs/diseno/auth-login.md); la entrada de emergencia con llave FIDO2
 * sigue estando en los dos modos.
 *
 * La contraseña se guarda SOLO como hash scrypt (con sal por usuario), nunca en
 * claro ni cifrada de forma reversible. El freno a la fuerza bruta (intentos
 * fallidos + bloqueo temporal) vive en la fila, para que aguante reinicios del
 * nodo. La sesión que abre un usuario de aquí lleva el oid `local:<id>`.
 */
export const usuariosLocales = pgTable('usuarios_locales', {
	id: text('id').primaryKey(),
	usuario: text('usuario').notNull().unique(),
	nombre: text('nombre').notNull(),
	correo: text('correo').notNull(),
	claveHash: text('clave_hash').notNull(),
	roles: jsonb('roles').$type<string[]>().notNull(),
	/* Al primer acceso (y tras un restablecimiento) la consola obliga a cambiarla. */
	debeCambiar: boolean('debe_cambiar').notNull().default(false),
	intentosFallidos: integer('intentos_fallidos').notNull().default(0),
	bloqueadoHasta: timestamp('bloqueado_hasta', { withTimezone: true }),
	/*
	 * El freno del segundo factor, aparte del de la contraseña (migración 0086,
	 * auditoría C04): una contraseña buena pone a cero el suyo, no este; este
	 * solo vuelve a cero con un factor bueno o un restablecimiento.
	 */
	intentosSegundoFactor: integer('intentos_segundo_factor').notNull().default(0),
	segundoFactorBloqueadoHasta: timestamp('segundo_factor_bloqueado_hasta', { withTimezone: true }),
	creada: creado(),
	ultimoAcceso: timestamp('ultimo_acceso', { withTimezone: true }),
	creadaPor: text('creada_por').notNull()
});

/*
 * Revisión de accesos (migración 0065, plan de fortificación §4.6): cada persona
 * que ha entrado en la consola, con su última entrada, venga de un usuario local
 * (`local:<id>`), del Entra propio o del de SeguridadSI, o de un OIDC. Ni el
 * soporte de SeguridadSI (su acceso es por petición, con plazo) ni la entrada
 * de emergencia están aquí. Una cuenta desactivada no puede abrir sesión: no se
 * borra, se reactiva desde la revisión. `reactivada` cuenta como entrada para el
 * plazo de inactividad: si no, volvería a caer a la hora siguiente.
 */
export const usuariosAcceso = pgTable('usuarios_acceso', {
	oid: text('oid').primaryKey(),
	correo: text('correo').notNull(),
	nombre: text('nombre').notNull(),
	roles: jsonb('roles').$type<string[]>().notNull().default([]),
	visto: timestamp('visto', { withTimezone: true }).notNull().defaultNow(),
	ultimaEntrada: timestamp('ultima_entrada', { withTimezone: true }),
	desactivada: timestamp('desactivada', { withTimezone: true }),
	desactivadaPor: text('desactivada_por'),
	/* `inactividad` (la consola, sola) o `manual`. */
	motivo: text('motivo'),
	reactivada: timestamp('reactivada', { withTimezone: true })
});

/* Cada revisión trimestral confirmada: quién, cuándo y la lista que vio (migración 0065). */
export const revisionesAcceso = pgTable('revisiones_acceso', {
	id: bigserial('id', { mode: 'number' }).primaryKey(),
	cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow(),
	quien: text('quien').notNull(),
	usuarios: jsonb('usuarios').$type<UsuarioRevisado[]>().notNull(),
	nota: text('nota')
});

export type UsuarioRevisado = {
	oid: string;
	correo: string;
	roles: string[];
	ultimaEntrada: string | null;
	activa: boolean;
};

/*
 * Lo que hace el soporte de SeguridadSI dentro de la consola (migración 0065):
 * cada petición de una sesión de soporte, con quién, qué ruta y qué respondió.
 * El cliente lo ve en Audit logs → Support sessions y sale a su SIEM
 * (auditoria.soporte-peticion). Las acciones (lo que no es una lectura) además
 * van a la auditoría encadenada como «support action».
 */
export const soporteRegistro = pgTable(
	'soporte_registro',
	{
		id: bigserial('id', { mode: 'number' }).primaryKey(),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow(),
		/* La huella de la sesión (sesiones.id): agrupa lo de una misma entrada. */
		sesion: text('sesion'),
		quien: text('quien').notNull(),
		metodo: text('metodo').notNull(),
		ruta: text('ruta').notNull(),
		accion: text('accion'),
		estado: integer('estado').notNull()
	},
	(t) => [index('soporte_registro_cuando').on(t.cuando)]
);

/*
 * Segundo factor de los usuarios locales (migración 0064, plan de fortificación
 * §4.1): passkeys (WebAuthn) y apps de autenticación (TOTP, RFC 6238).
 *
 * - passkey: `id` es el id de la credencial; se guarda su clave pública y el
 *   contador, como en las llaves de emergencia.
 * - totp: `id` es un uuid; `secreto` va cifrado con la clave del nodo
 *   (secretos.ts, contexto «totp»), nunca en claro. `ultimoPaso` es el último
 *   intervalo de 30 s aceptado: el mismo código no vale dos veces.
 *
 * Al retirar el usuario se van con él (on delete cascade).
 */
export const factoresUsuario = pgTable(
	'factores_usuario',
	{
		id: text('id').primaryKey(),
		usuarioId: text('usuario_id')
			.notNull()
			.references(() => usuariosLocales.id, { onDelete: 'cascade' }),
		tipo: text('tipo').$type<'passkey' | 'totp'>().notNull(),
		nombre: text('nombre').notNull(),
		clavePublica: text('clave_publica'),
		contador: integer('contador').notNull().default(0),
		transportes: jsonb('transportes').$type<string[]>(),
		secreto: text('secreto'),
		ultimoPaso: integer('ultimo_paso').notNull().default(0),
		creada: creado(),
		ultimoUso: timestamp('ultimo_uso', { withTimezone: true })
	},
	(t) => [
		index('factores_usuario_usuario').on(t.usuarioId),
		check('factores_usuario_tipo', sql`${t.tipo} in ('passkey', 'totp')`)
	]
);

/*
 * Códigos de recuperación del segundo factor: diez por usuario, cada uno vale
 * una vez. Solo su SHA-256: se enseñan una sola vez al crearlos.
 */
export const codigosRecuperacionMfa = pgTable(
	'codigos_recuperacion_mfa',
	{
		usuarioId: text('usuario_id')
			.notNull()
			.references(() => usuariosLocales.id, { onDelete: 'cascade' }),
		hash: text('hash').notNull(),
		creada: creado()
	},
	(t) => [primaryKey({ columns: [t.usuarioId, t.hash] })]
);

/*
 * Lo que cada persona elige para sí, entre por donde entre: se cuelga del oid de
 * la sesión (`local:<id>`, `emergencia:<id>` o el de Entra), porque quien entra
 * con Entra no tiene fila propia en el nodo. No lleva clave ajena a
 * `usuarios_locales` por eso mismo: al retirar un usuario local, la borra `retirar`.
 *
 * `zonaHoraria` nula: sigue la del navegador (lib/server/zona-horaria.ts).
 */
export const preferenciasUsuario = pgTable('preferencias_usuario', {
	oid: text('oid').primaryKey(),
	zonaHoraria: text('zona_horaria'),
	actualizada: timestamp('actualizada', { withTimezone: true }).notNull().defaultNow()
});

/*
 * Códigos para recuperar la contraseña de un usuario local (auth/recuperar.ts).
 * Solo el hash del código; caduca, aguanta pocos intentos y se cierra al usarlo
 * o al pedir otro. Origen «correo»: lo pidió alguien en /sign-in/recover.
 */
export const recuperacionesClave = pgTable(
	'recuperaciones_clave',
	{
		id: text('id').primaryKey(),
		usuarioId: text('usuario_id')
			.notNull()
			.references(() => usuariosLocales.id, { onDelete: 'cascade' }),
		codigoHash: text('codigo_hash').notNull(),
		origen: text('origen').notNull(),
		intentos: integer('intentos').notNull().default(0),
		caduca: timestamp('caduca', { withTimezone: true }).notNull(),
		/* Usado, o anulado al pedir otro. */
		cerrada: timestamp('cerrada', { withTimezone: true }),
		creada: creado()
	},
	(t) => [index('recuperaciones_clave_usuario').on(t.usuarioId, t.creada)]
);

/*
 * Incidentes por puntos (incidentes-motor.ts): un origen haciendo algo, con
 * principio y fin. Se abre al tocar una trampa que siempre es ataque, una
 * interna, o al pasar el umbral de puntos en una hora; se cierra tras una hora
 * sin actividad. Como mucho uno abierto por origen.
 */
export const incidentesAbiertos = pgTable(
	'incidentes_motor',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		/* La IP del origen. */
		origen: text('origen').notNull(),
		estado: text('estado', { enum: ['abierto', 'cerrado'] })
			.notNull()
			.default('abierto'),
		/* Por qué se abrió: siempre, credencial, interno o umbral. */
		motivo: text('motivo').notNull(),
		severidad: text('severidad', { enum: ['baja', 'media', 'alta', 'critica'] }).notNull(),
		puntos: integer('puntos').notNull().default(0),
		eventos: integer('eventos').notNull().default(0),
		/* Las trampas que ha tocado (ids). */
		trampas: jsonb('trampas').$type<string[]>().notNull().default([]),
		/* El primer y el último evento (reloj del sensor). */
		primero: timestamp('primero', { withTimezone: true }).notNull(),
		ultimo: timestamp('ultimo', { withTimezone: true }).notNull(),
		/* La última vez que llegó algo suyo (reloj de la consola): decide el cierre. */
		actividad: timestamp('actividad', { withTimezone: true }).notNull().defaultNow(),
		abierto: timestamp('abierto', { withTimezone: true }).notNull().defaultNow(),
		cerrado: timestamp('cerrado', { withTimezone: true }),
		/* La última vez que se avisó (abrir o novedades) y lo que ha llegado desde entonces. */
		avisado: timestamp('avisado', { withTimezone: true }),
		pendientes: integer('pendientes').notNull().default(0),
		/* Alguien contestó desde el aviso (lo-miro, bloqueada o es-mio): ya no se escala. */
		atendido: timestamp('atendido', { withTimezone: true }),
		atendidoPor: text('atendido_por'),
		atendidoComo: text('atendido_como'),
		/*
		 * Alguien del panel de SeguridadSI dijo que lo atiende (atenciones del estado deseado).
		 * Solo para el escalado hacia SeguridadSI: el aviso y las salidas del cliente siguen
		 * (docs/diseno/frenos-del-nodo.md). Antes ponía `atendido`, y un panel tomado podía
		 * silenciar los incidentes de todos sus clientes.
		 */
		atencionPanel: timestamp('atencion_panel', { withTimezone: true }),
		atencionPanelPor: text('atencion_panel_por'),
		/* Hasta qué cambio lo tiene el panel, si el cliente comparte sus incidentes (vigilancia.ts). */
		subido: timestamp('subido', { withTimezone: true }),
		/* La última vez que se escaló por falta de respuesta, y cuántas van. */
		escalado: timestamp('escalado', { withTimezone: true }),
		escalados: integer('escalados').notNull().default(0),
		/*
		 * Ninguna conexión ha venido de esta IP: salió del cuerpo de un POST, que escribe
		 * cualquiera con el token. El aviso lo dice y no ofrece bloquearla. La consola
		 * anterior no la escribe: false, como hasta ahora.
		 */
		sinConexion: boolean('sin_conexion').notNull().default(false),
		/*
		 * Cuándo lo aceptó el panel de SeguridadSI, si se escala hasta allí. Aparte de
		 * «escalados», que cuenta los avisos al cliente: lo que no quepa en una vuelta o el
		 * panel no acepte se vuelve a intentar en la siguiente.
		 */
		alPanel: timestamp('al_panel', { withTimezone: true }),
		/*
		 * La frase de por qué puede ser un escáner, aunque no se haya apartado
		 * (indicioDeEscaner): el User-Agent, que cualquiera escribe, o una red de un servicio
		 * que nadie documenta como escáner. Solo informa: el incidente se abre igual. Se borra
		 * en cuanto llega algo suyo que no lo parece. La consola anterior no la escribe: null.
		 */
		posibleEscaner: text('posible_escaner')
	},
	(t) => [
		/* Uno abierto por origen: dos entregas a la vez no abren dos. */
		uniqueIndex('incidentes_motor_abierto')
			.on(t.origen)
			.where(sql`${t.estado} = 'abierto'`),
		index('incidentes_motor_estado').on(t.estado, t.actividad),
		index('incidentes_motor_abierto_en').on(t.abierto)
	]
);

/*
 * Las notas de un incidente (incidentes-motor.ts, anotarIncidente): las pone
 * quien lo trabaja, desde la consola o con un token de escritura de la API.
 * Solo se añaden, nunca se editan ni se borran a mano; se van con el
 * incidente (FK ON DELETE CASCADE). Tabla nueva (0071): la consola anterior ni
 * la ve.
 */
export const notasIncidente = pgTable(
	'notas_incidente',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		incidente: uuid('incidente')
			.notNull()
			.references(() => incidentesAbiertos.id, { onDelete: 'cascade' }),
		texto: text('texto').notNull(),
		quien: text('quien').notNull(),
		/* «consola» o «api»: lo escrito por la API puede venir de un agente y se marca. */
		via: text('via', { enum: ['consola', 'api'] })
			.notNull()
			.default('consola'),
		creado: creado()
	},
	(t) => [index('notas_incidente_incidente').on(t.incidente, t.creado)]
);

/*
 * Orígenes conocidos (origenes.ts): lo tuyo que toca las trampas —un escáner,
 * la monitorización, un administrador—. Junta lo que antes eran la lista
 * blanca de IP y redes, silenciar ruido y las reglas de triaje por IP: sus
 * eventos se guardan, pero no abren incidentes ni avisan, Respuesta no los
 * toca, se marcan revisados y no se comparten. Con horario, solo cuenta dentro
 * de él (el escáner de los lunes a las 3).
 */
export type HorarioOrigen = {
	/* 1 lunes … 7 domingo; vacío o sin poner, todos. */
	dias: number[];
	/* HH:MM en la zona; si hasta < desde, cruza la medianoche. */
	desde: string;
	hasta: string;
	zona: string;
};

export const origenesConocidos = pgTable(
	'origenes_conocidos',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		nombre: text('nombre').notNull(),
		/* Una IP o una red (CIDR), IPv4 o IPv6. */
		patron: text('patron').notNull(),
		horario: jsonb('horario').$type<HorarioOrigen>(),
		/* Sin poner, para siempre. */
		caduca: timestamp('caduca', { withTimezone: true }),
		activo: boolean('activo').notNull().default(true),
		nota: text('nota'),
		/* manual, es-mio, propuesta o migrado-blanca/-silencio/-triaje. */
		procedencia: text('procedencia').notNull().default('manual'),
		quien: text('quien').notNull(),
		creado: timestamp('creado', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [index('origenes_conocidos_activo').on(t.activo)]
);

/*
 * «¿Es tu escáner?» que alguien descartó (origenes.ts): la IP y la hora de la semana en que
 * se repite. Una fila por descarte, sin tope: antes eran las últimas 500 claves en un ajuste
 * (`origenes_descartados`), y en un nodo grande volvían las más viejas.
 */
export const origenesDescartados = pgTable(
	'origenes_propuestas_descartadas',
	{
		ip: text('ip').notNull(),
		dia: integer('dia').notNull(),
		hora: integer('hora').notNull(),
		quien: text('quien').notNull(),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [primaryKey({ columns: [t.ip, t.dia, t.hora] })]
);

/*
 * Modo pentest (pentest.ts): una ventana en la que lo que llega de las IP del
 * equipo de pentest (o de cualquiera, sin IP) se guarda sin avisar, sin abrir
 * incidentes y sin que Respuesta lo bloquee. Al terminar se hace su informe.
 */
export type InformePentest = {
	eventos: number;
	primero: string | null;
	ultimo: string | null;
	porIp: { ip: string; eventos: number; trampas: number }[];
	porTrampa: { trampa: string; nombre: string; eventos: number }[];
	porAccion: Record<string, number>;
	porSeveridad: Record<string, number>;
	usuarios: { usuario: string; veces: number }[];
	credenciales: number;
	comandos: number;
	/* Las trampas puestas que no tocó: lo que su reconocimiento no encontró. */
	noTocadas: { trampa: string; nombre: string }[];
	/* Con IP declaradas, lo que llegó de otras en la ventana (eso sí avisó). */
	otras: { ip: string; eventos: number }[];
};

export const ventanasPentest = pgTable(
	'ventanas_pentest',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		nombre: text('nombre').notNull(),
		/* IP o redes del equipo de pentest; vacío, todas. */
		ips: jsonb('ips').$type<string[]>().notNull().default([]),
		desde: timestamp('desde', { withTimezone: true }).notNull(),
		hasta: timestamp('hasta', { withTimezone: true }).notNull(),
		nota: text('nota'),
		quien: text('quien').notNull(),
		creado: timestamp('creado', { withTimezone: true }).notNull().defaultNow(),
		/* Cuándo se avisó de que empezaba (nulo: aún no). */
		avisadoInicio: timestamp('avisado_inicio', { withTimezone: true }),
		/* El informe, hecho al terminar (nulo: aún no). */
		informe: jsonb('informe').$type<InformePentest>(),
		terminado: timestamp('terminado', { withTimezone: true })
	},
	(t) => [index('ventanas_pentest_hasta').on(t.hasta)]
);

/* Un aviso de salud que una ventana de mantenimiento calló, por su clave de avisos_salud. */
export type CalladoMantenimiento = { codigo: string; nombre: string; desde: string };

/* Lo que pasó durante una ventana de mantenimiento, hecho al terminar (mantenimiento.ts). */
export type ResumenMantenimiento = {
	/* Los eventos de su alcance: se guardan y avisan como siempre. */
	eventos: number;
	porSeveridad: Record<string, number>;
	porTrampa: { trampa: string; nombre: string; eventos: number }[];
	/* Los avisos de salud que no salieron (sensor callado, trampa caída o parada). */
	callados: ({ clave: string } & CalladoMantenimiento)[];
	/* Los sensores de su alcance que al terminar seguían sin latir: ahora sí avisan. */
	sinVolver: { id: string; nombre: string }[];
};

/*
 * Ventanas de mantenimiento (mantenimiento.ts): una parada programada de todo
 * el nodo, de unos sitios (destinos) o de unos sensores. Mientras dura, los
 * avisos de SALUD de su alcance no salen (sensor sin latido, silencio, trampa
 * caída o parada); los eventos se guardan y avisan igual. Tienen tope de
 * duración, terminan solas y dejan un resumen.
 */
export const ventanasMantenimiento = pgTable(
	'ventanas_mantenimiento',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		nombre: text('nombre').notNull(),
		/* nodo: todo; sitios: ids de destinos; sensores: ids de sensores. */
		alcance: text('alcance', { enum: ['nodo', 'sitios', 'sensores'] }).notNull(),
		objetivos: jsonb('objetivos').$type<string[]>().notNull().default([]),
		desde: timestamp('desde', { withTimezone: true }).notNull(),
		hasta: timestamp('hasta', { withTimezone: true }).notNull(),
		nota: text('nota'),
		quien: text('quien').notNull(),
		creado: timestamp('creado', { withTimezone: true }).notNull().defaultNow(),
		/* Quién la cerró antes de tiempo (nulo: terminó sola o sigue). */
		cerradaPor: text('cerrada_por'),
		avisadoInicio: timestamp('avisado_inicio', { withTimezone: true }),
		/* Lo que se calló, por clave de avisos_salud; se va llenando mientras dura. */
		callado: jsonb('callado').$type<Record<string, CalladoMantenimiento>>().notNull().default({}),
		resumen: jsonb('resumen').$type<ResumenMantenimiento>(),
		terminado: timestamp('terminado', { withTimezone: true })
	},
	(t) => [index('ventanas_mantenimiento_hasta').on(t.hasta)]
);

/*
 * Los enlaces de los botones de un aviso (enlaces-aviso.ts) que ya se han
 * usado: cada uno vale una vez. Se guarda la huella del enlace, no el enlace.
 */
export const enlacesUsados = pgTable('enlaces_usados', {
	huella: text('huella').primaryKey(),
	incidente: uuid('incidente').notNull(),
	accion: text('accion').notNull(),
	quien: text('quien').notNull(),
	usado: timestamp('usado', { withTimezone: true }).notNull().defaultNow()
});

/*
 * Las plantillas propias del cliente (contrato, plantilla.ts): grupos de trampas que
 * monta desde el constructor, en la edición Cloud. Las del catálogo no están
 * aquí: viajan en modulos/plantillas. El id empieza por «custom-».
 */
export const plantillas = pgTable('plantillas', {
	id: text('id').primaryKey(),
	nombre: text('nombre').notNull(),
	descripcion: text('descripcion').notNull(),
	entorno: text('entorno'),
	piezas: jsonb('piezas').$type<PiezaPlantilla[]>().notNull(),
	quien: text('quien').notNull(),
	creado: creado(),
	cambiado: timestamp('cambiado', { withTimezone: true }).notNull().defaultNow()
});

/*
 * Tokens de la API pública de solo lectura y del MCP de control
 * (lib/server/api/tokens.ts). Pieza de Cloud: en Community no hay rutas que la
 * usen, aunque la tabla viaje con el esquema compartido.
 *
 * Del token solo se guarda su sha256: tiene 256 bits de azar, así que no hace
 * falta un hash lento, y quien lea la base no puede usarlo. «prefijo» son sus
 * primeros caracteres, para reconocerlo en la lista sin poder reconstruirlo.
 *
 * Un token «personal» vale lo que valga quien lo creó: «creadorOid» es su
 * identidad (`local:<id>` o la de Entra), y en cada petición se mira que esa
 * persona siga existiendo y siga siendo administradora. Una «cuenta de
 * servicio» (tipo «servicio», para un SIEM o un SOAR) no depende de nadie:
 * caduca siempre, puede ir atada a unas redes de origen y la revoca o rota
 * cualquier administrador. Revocar no borra la fila: la auditoría la nombra.
 *
 * Columnas nuevas (0071) con valor por defecto o nulas: la consola anterior
 * sigue leyendo y escribiendo la tabla como antes, y para ella todo token es
 * personal (una cuenta de servicio vuelve a depender de su creador: falla
 * cerrado, nunca abierto).
 */
export const tokensApi = pgTable(
	'tokens_api',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		nombre: text('nombre').notNull(),
		hash: text('hash').notNull(),
		prefijo: text('prefijo').notNull(),
		/* read, propose y write (tokens.ts). Una lista para que un alcance nuevo no pida otra migración. */
		alcance: jsonb('alcance').$type<string[]>().notNull().default(['read']),
		creadorOid: text('creador_oid').notNull(),
		creadorNombre: text('creador_nombre').notNull(),
		creadorCorreo: text('creador_correo').notNull(),
		creado: creado(),
		/* Los que se crean ahora siempre caducan (migración 0107); nula solo en filas antiguas. */
		caduca: timestamp('caduca', { withTimezone: true }),
		ultimoUso: timestamp('ultimo_uso', { withTimezone: true }),
		revocado: timestamp('revocado', { withTimezone: true }),
		revocadoPor: text('revocado_por'),
		tipo: text('tipo', { enum: ['personal', 'servicio'] })
			.notNull()
			.default('personal'),
		/* Solo cuentas de servicio: las IP o redes (CIDR) desde las que vale. Nula: desde cualquiera. */
		redes: jsonb('redes').$type<string[]>(),
		/*
		 * Las herramientas del MCP (y sus rutas de /api/v1) a las que llega, dentro
		 * de su alcance: lib/server/api/herramientas.ts. Nula: todas las de su alcance.
		 */
		herramientas: jsonb('herramientas').$type<string[]>(),
		/* La IP de su último uso, para la lista. */
		ultimaIp: text('ultima_ip'),
		/*
		 * Al rotar una cuenta de servicio, el secreto de antes sigue valiendo hasta
		 * «anteriorHasta» (el plazo de gracia que se elige), para cambiarlo en el
		 * SIEM sin cortar. Nulos: no hay secreto anterior que valga.
		 */
		anteriorHash: text('anterior_hash'),
		anteriorHasta: timestamp('anterior_hasta', { withTimezone: true }),
		rotado: timestamp('rotado', { withTimezone: true }),
		rotadoPor: text('rotado_por'),
		/*
		 * De quién depende una cuenta de servicio: su creador hasta que otro
		 * administrador la rota, y desde entonces ese. Si a esa persona (usuario
		 * local) se la borra, se le quita el rol de administrador o se le
		 * restablece o recupera la contraseña, la cuenta se revoca
		 * (auth/local.ts, revocarTokensApiDe). Nulo: su creador.
		 */
		propietarioOid: text('propietario_oid'),
		propietarioNombre: text('propietario_nombre'),
		propietarioCorreo: text('propietario_correo')
	},
	(t) => [
		uniqueIndex('tokens_api_hash').on(t.hash),
		index('tokens_api_anterior').on(t.anteriorHash)
	]
);

/*
 * Peticiones de despliegue del MCP guiado (lib/server/api/peticiones.ts). Un
 * agente con un token de alcance «propose» deja aquí un borrador ya validado;
 * no se despliega nada hasta que un administrador lo aprueba en Ajustes → API,
 * y al aprobar se vuelve a validar todo y se pone por el alta normal.
 *
 * «borrador» lleva solo lo que entiende el alta: módulo, destino, id, nombre,
 * vía, dirección y parámetros, validados contra el esquema del módulo; nada
 * que la consola ejecute tal cual. «motivo» y «objetivo» los escribió el agente:
 * texto no confiable, recortado y sin caracteres invisibles al guardarlo, y
 * escapado y marcado al enseñarlo. Pieza de Cloud, como tokens_api.
 */
export type PiezaPeticion = {
	modulo: string;
	destino: string;
	id: string;
	nombre: string;
	via?: string;
	escucha: string;
	valores: Record<string, string>;
};
export type ResultadoPieza = {
	id: string;
	resultado: 'creada' | 'con-pasos' | 'fallida';
	errores?: string[];
};

export const peticionesApi = pgTable(
	'peticiones_api',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		/* El token con que se pidió y quién lo creó, copiados: el token puede revocarse después. */
		tokenId: uuid('token_id').notNull(),
		tokenNombre: text('token_nombre').notNull(),
		creadorOid: text('creador_oid').notNull(),
		creadorNombre: text('creador_nombre').notNull(),
		creadorCorreo: text('creador_correo').notNull(),
		creado: creado(),
		caduca: timestamp('caduca', { withTimezone: true }).notNull(),
		motivo: text('motivo').notNull(),
		objetivo: text('objetivo'),
		borrador: jsonb('borrador').$type<PiezaPeticion[]>().notNull(),
		/* Caducada no es un estado: es una pendiente con «caduca» ya pasada. */
		/* «parcial»: aprobada, pero alguna trampa no se pudo poner (resultado dice cuál). */
		estado: text('estado', { enum: ['pendiente', 'aplicada', 'parcial', 'rechazada'] })
			.notNull()
			.default('pendiente'),
		decidida: timestamp('decidida', { withTimezone: true }),
		decididaPor: text('decidida_por'),
		resultado: jsonb('resultado').$type<ResultadoPieza[]>()
	},
	(t) => [index('peticiones_api_token').on(t.tokenId, t.estado)]
);

/*
 * Los móviles emparejados con la app de Sugardaddy (docs/diseno/app-movil.md),
 * para mandarles el aviso push de una alerta. Pieza de Cloud, como tokens_api:
 * cada uno va atado al token personal con que se emparejó y cae con él (borrado
 * en cascada si la fila del token se borra; al revocarlo se borran a mano, y un
 * token revocado o caducado no recibe push aunque quede alguno).
 *
 * «push_token» es el de APNs (hex) o FCM: lo da el sistema del móvil, es único y
 * por él se actualiza un dispositivo que se vuelve a registrar. «etiqueta» es
 * opaca (16 hex al azar): viaja con cada push para que la app sepa de qué
 * consola es sin que la central ni Apple o Google vean el nombre del cliente.
 * «severidad_minima» en el valor de la API (low…critical), como la pide la app.
 */
export const dispositivosMovil = pgTable(
	'dispositivos_movil',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		tokenId: uuid('token_id')
			.notNull()
			.references(() => tokensApi.id, { onDelete: 'cascade' }),
		plataforma: text('plataforma', { enum: ['ios', 'android'] }).notNull(),
		pushToken: text('push_token').notNull(),
		nombre: text('nombre').notNull(),
		severidadMinima: text('severidad_minima', {
			enum: ['low', 'medium', 'high', 'critical']
		})
			.notNull()
			.default('high'),
		etiqueta: text('etiqueta').notNull(),
		creado: creado(),
		/* El último push que la central dio por enviado, y los fallos seguidos desde entonces. */
		ultimoEnvio: timestamp('ultimo_envio', { withTimezone: true }),
		fallos: integer('fallos').notNull().default(0),
		/*
		 * Cuándo la central aceptó la huella de su push_token (api/push.ts): solo manda a
		 * los móviles que registró este nodo. null: aún no, y se registra antes de mandarle nada.
		 */
		enCentral: timestamp('en_central', { withTimezone: true })
	},
	(t) => [
		uniqueIndex('dispositivos_movil_push_token').on(t.pushToken),
		index('dispositivos_movil_token').on(t.tokenId)
	]
);

/*
 * Los códigos de emparejar la app móvil (api/movil.ts): la pestaña «Mobile app» enseña
 * uno en un QR y la app lo canjea por un token personal (POST /api/v1/mobile/pairing/
 * claim). De un solo uso y de 5 minutos; solo se guarda su sha256. El token se crea al
 * canjearlo, a nombre de quien generó el código y con las reglas de crearToken
 * comprobadas en ese momento: un código que nadie canjea no deja nada vivo.
 *
 * Al canjearlo se apuntan el dispositivo, su plataforma, la IP y el token creado (si
 * se pudo crear: «token_id» null con «canjeado» puesto es un canje rechazado).
 */
export const codigosMovil = pgTable(
	'codigos_movil',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		hash: text('hash').notNull(),
		creadorOid: text('creador_oid').notNull(),
		creadorNombre: text('creador_nombre').notNull(),
		creadorCorreo: text('creador_correo').notNull(),
		/* Los roles de quien lo generó, para crearToken; en el canje se mira además que sigue valiendo. */
		creadorRoles: text('creador_roles').array().notNull(),
		creado: creado(),
		caduca: timestamp('caduca', { withTimezone: true }).notNull(),
		canjeado: timestamp('canjeado', { withTimezone: true }),
		dispositivo: text('dispositivo'),
		plataforma: text('plataforma'),
		ipCanje: text('ip_canje'),
		tokenId: uuid('token_id').references(() => tokensApi.id, { onDelete: 'set null' })
	},
	(t) => [
		uniqueIndex('codigos_movil_hash').on(t.hash),
		index('codigos_movil_creador').on(t.creadorOid, t.creado),
		index('codigos_movil_token').on(t.tokenId)
	]
);

/*
 * Fuentes de IOC (docs/diseno/respuesta-ioc-externo.md): quien manda indicadores
 * desde fuera (el SIEM o el SOC del cliente, un agente por MCP) para que actúen
 * los conectores de Respuesta. Cada fuente tiene su credencial propia (token
 * «sdioc_», que no vale para el resto de la API) y su clave para firmar cada
 * envío, cifrada con la clave del nodo. Empieza siempre en «rodaje»: todo lo que
 * manda se simula y no se ejecuta nada hasta que se autorice (fase 2).
 *
 * alcance: {clase de IOC: {módulo de respuesta: nivel}}. El nivel
 * («automatico» | «aprobacion») se usa al pasar a «activa»; en rodaje solo dice
 * qué se habría hecho.
 */
export type NivelFuente = 'automatico' | 'aprobacion';
export type AlcanceFuente = Record<string, Record<string, NivelFuente>>;
export const ESTADOS_FUENTE = ['rodaje', 'activa', 'congelada', 'revocada'] as const;

export const fuentesIoc = pgTable(
	'fuentes_ioc',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		nombre: text('nombre').notNull(),
		estado: text('estado', { enum: ESTADOS_FUENTE }).notNull().default('rodaje'),
		/* sha256 del token: el token se enseña una vez y no se guarda. */
		hash: text('hash').notNull(),
		prefijo: text('prefijo').notNull(),
		/* La clave HMAC de las firmas, cifrada (secretos.ts, contexto «fuente-ioc:<id>»). */
		claveFirma: text('clave_firma').notNull(),
		/* Las IP o redes desde las que vale. Obligatorias: una fuente no se usa desde cualquier sitio. */
		redes: jsonb('redes').$type<string[]>().notNull(),
		alcance: jsonb('alcance').$type<AlcanceFuente>().notNull().default({}),
		/* Cuánto dura, como mucho, lo que ejecuta (días) y cuántos IOC acepta por hora. */
		caducidadMaxDias: integer('caducidad_max_dias').notNull().default(7),
		topeHora: integer('tope_hora').notNull().default(50),
		creadorOid: text('creador_oid').notNull(),
		creadorNombre: text('creador_nombre').notNull(),
		creadorCorreo: text('creador_correo').notNull(),
		creado: creado(),
		/* La credencial caduca siempre (30 o 90 días), como una cuenta de servicio. */
		caduca: timestamp('caduca', { withTimezone: true }).notNull(),
		ultimoUso: timestamp('ultimo_uso', { withTimezone: true }),
		ultimaIp: text('ultima_ip'),
		revocado: timestamp('revocado', { withTimezone: true }),
		revocadoPor: text('revocado_por'),
		/*
		 * Por dónde manda (0090): «api» firma cada envío (POST /api/v1/iocs); «mcp» es un
		 * agente por MCP (/api/mcp/iocs), que no puede firmar, y por eso todo lo suyo
		 * espera a una persona, siempre (decisión de Kino, 2026-11-30).
		 */
		tipo: text('tipo', { enum: ['api', 'mcp'] })
			.notNull()
			.default('api'),
		/* Fase 2 (0089): cuándo la autorizaron dos personas, y por qué se congeló. */
		autorizada: timestamp('autorizada', { withTimezone: true }),
		congelada: timestamp('congelada', { withTimezone: true }),
		motivoCongelada: text('motivo_congelada')
	},
	(t) => [uniqueIndex('fuentes_ioc_hash').on(t.hash)]
);

/* Los nonce de los envíos de las últimas 24 horas: un envío capturado no se repite. */
export const fuentesIocNonces = pgTable(
	'fuentes_ioc_nonces',
	{
		fuente: uuid('fuente')
			.notNull()
			.references(() => fuentesIoc.id, { onDelete: 'cascade' }),
		nonce: text('nonce').notNull(),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [
		primaryKey({ columns: [t.fuente, t.nonce] }),
		index('fuentes_ioc_nonces_cuando').on(t.cuando)
	]
);

/*
 * Cada IOC que manda una fuente, aceptado o no, y qué pasó con él. «motivo» y
 * «referencia» los escribe la fuente: se enseñan como texto y nunca se
 * interpretan. «simulacion»: lo que habría hecho cada conector (rodaje).
 */
export type PasoFuente = {
	modulo: string;
	nombre: string;
	nivel: NivelFuente;
	resultado: 'actuaria' | 'pediria-aprobacion' | 'inactivo' | 'bloqueada' | 'fuera-de-catalogo';
	detalle?: string;
};

export const iocsRecibidos = pgTable(
	'iocs_recibidos',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		fuente: uuid('fuente')
			.notNull()
			.references(() => fuentesIoc.id, { onDelete: 'cascade' }),
		clase: text('clase').notNull(),
		valor: text('valor').notNull(),
		estado: text('estado', { enum: ['aceptado', 'rechazado'] }).notNull(),
		/* El código del rechazo (el que se devuelve) y la explicación para la consola. */
		codigo: text('codigo'),
		explicacion: text('explicacion'),
		motivo: text('motivo'),
		referencia: text('referencia'),
		/* En qué estado estaba la fuente al recibirlo. */
		fase: text('fase', { enum: ESTADOS_FUENTE }).notNull(),
		simulacion: jsonb('simulacion').$type<PasoFuente[]>(),
		ip: text('ip'),
		recibido: timestamp('recibido', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [index('iocs_recibidos_fuente').on(t.fuente, t.recibido)]
);

/*
 * Autorizar que una fuente automatice (fase 2): lo pide una persona y lo confirma
 * OTRA, las dos con el segundo factor reciente. «propuesta» es el alcance con sus
 * niveles tal como quedará. Caduca a las 24 horas sin confirmar.
 */
export const autorizacionesFuente = pgTable(
	'autorizaciones_fuente',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		fuente: uuid('fuente')
			.notNull()
			.references(() => fuentesIoc.id, { onDelete: 'cascade' }),
		propuesta: jsonb('propuesta').$type<AlcanceFuente>().notNull(),
		estado: text('estado', { enum: ['pendiente', 'confirmada', 'rechazada', 'caducada'] })
			.notNull()
			.default('pendiente'),
		pedidaOid: text('pedida_oid').notNull(),
		pedidaPor: text('pedida_por').notNull(),
		pedida: timestamp('pedida', { withTimezone: true }).notNull().defaultNow(),
		decididaOid: text('decidida_oid'),
		decididaPor: text('decidida_por'),
		decidida: timestamp('decidida', { withTimezone: true })
	},
	(t) => [
		index('autorizaciones_fuente_fuente').on(t.fuente, t.estado),
		/* Una sola pendiente por fuente. */
		uniqueIndex('autorizaciones_fuente_pendiente')
			.on(t.fuente)
			.where(sql`${t.estado} = 'pendiente'`)
	]
);

/*
 * Lo que hizo (o quedó esperando) cada conector con un IOC de una fuente activa.
 * Aparte de `ejecuciones`, que va atada a un evento de trampa y a una regla.
 */
export const ESTADOS_EJECUCION_FUENTE = [
	'ejecutada',
	'fallida',
	'bloqueada',
	'pendiente-aprobacion',
	'rechazada',
	'retirada'
] as const;

export const ejecucionesFuente = pgTable(
	'ejecuciones_fuente',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		fuente: uuid('fuente')
			.notNull()
			.references(() => fuentesIoc.id, { onDelete: 'cascade' }),
		recibido: uuid('recibido').references(() => iocsRecibidos.id, { onDelete: 'set null' }),
		modulo: text('modulo').notNull(),
		clase: text('clase').notNull(),
		objetivo: text('objetivo').notNull(),
		nivel: text('nivel', { enum: ['automatico', 'aprobacion'] }).notNull(),
		estado: text('estado', { enum: ESTADOS_EJECUCION_FUENTE }).notNull(),
		/* Lo que devolvió el conector o qué lo paró. Nunca secretos (tapar). */
		motivo: text('motivo'),
		/* Hasta cuándo dura lo que se puso (la caducidad de la fuente). */
		caduca: timestamp('caduca', { withTimezone: true }),
		decididaPor: text('decidida_por'),
		decidida: timestamp('decidida', { withTimezone: true }),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [
		index('ejecuciones_fuente_fuente').on(t.fuente, t.cuando),
		index('ejecuciones_fuente_objetivo').on(t.modulo, t.objetivo, t.estado)
	]
);

/*
 * Con qué huella TLS (JA4) ha hablado cada IP a las trampas, para ver «la misma huella
 * desde otras IP» en la ficha del incidente. Una fila por pareja (JA4, IP), no por
 * evento: con millones de eventos sigue siendo pequeña. Solo entran las JA4 que no son
 * de una biblioteca común (quien-es-huellas.ts). Sin clave a `eventos`: la poda por
 * plazo de conservación la hace borrarAntesDe por «ultima».
 */
export const huellasTls = pgTable(
	'huellas_tls',
	{
		ja4: text('ja4').notNull(),
		ip: text('ip').notNull(),
		primera: timestamp('primera', { withTimezone: true }).notNull(),
		ultima: timestamp('ultima', { withTimezone: true }).notNull(),
		eventos: integer('eventos').notNull().default(1)
	},
	(t) => [
		primaryKey({ columns: [t.ja4, t.ip] }),
		index('huellas_tls_ip').on(t.ip),
		index('huellas_tls_ultima').on(t.ultima)
	]
);

/*
 * La infraestructura que el atacante dejó en un evento (infraestructura-atacante.ts,
 * idea 7 de docs/diseno/honey-artex.md): endpoints, proxies, webhooks, callbacks, el
 * destino al que intenta salir, dominios OAST y sus claves. Copia para buscar y
 * enseñar: manda la línea del evento. Las claves van solo enmascaradas, con su
 * huella para reconocerlas en otra IP; nunca en claro. Se va con su evento.
 */
export const infraestructuraAtacante = pgTable(
	'infraestructura_atacante',
	{
		evento: uuid('evento')
			.notNull()
			.references(() => eventos.id, { onDelete: 'cascade' }),
		clase: text('clase').notNull(),
		campo: text('campo').notNull(),
		valor: text('valor').notNull(),
		host: text('host'),
		huella: text('huella'),
		/* Copias del evento, para buscar por IP o usuario sin unir. */
		ip: text('ip'),
		cuando: timestamp('cuando', { withTimezone: true }).notNull()
	},
	(t) => [
		primaryKey({ columns: [t.evento, t.clase, t.valor] }),
		index('infraestructura_atacante_ip').on(t.ip, t.cuando),
		index('infraestructura_atacante_host').on(t.host),
		index('infraestructura_atacante_huella').on(t.huella)
	]
);

/*
 * Validación (simulación de adversarios, fase 1: docs/diseno/simulacion-adversarios.md).
 * Lo que Purple Team guardaba en el navegador. Los valores de estado se quedan en
 * inglés ('Confirmed', 'Open'…) porque son el vocabulario de la exportación al SOC
 * (purpleteam.soc-export) y de lo que traigan los conectores. Solo con el módulo
 * de licencia «simulacion»; en Community las tablas quedan vacías. Los jsonb no llevan
 * tipo aquí porque sus tipos (lib/validacion) no van en Community: los pone repositorio.ts.
 */
export const validacionCampanas = pgTable('validacion_campanas', {
	id: uuid('id').primaryKey().defaultRandom(),
	nombre: text('nombre').notNull(),
	quien: text('quien').notNull(),
	creado: creado()
});

/*
 * Un ejercicio y sus repeticiones (anterior → el que repite). «plan» es la copia de la
 * ficha y el perfil del entorno al crearlo (catalogo.ts preparar); sin plan es el
 * ejercicio DNS de serie. «inicio» en UTC sin zona, AAAA-MM-DDTHH:MM, como la pantalla.
 * Las etapas que declara el analista (prevención, incidente, confirmación) van en
 * «etapas»: son tres como mucho y siempre se leen con el ejercicio.
 */
export const validacionEjercicios = pgTable(
	'validacion_ejercicios',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		campana: uuid('campana').references(() => validacionCampanas.id),
		anterior: uuid('anterior').references((): AnyPgColumn => validacionEjercicios.id),
		version: text('version').notNull(),
		entorno: text('entorno').notNull(),
		equipo: text('equipo').notNull(),
		inicio: text('inicio').notNull(),
		plan: jsonb('plan'),
		cambio: text('cambio'),
		etapas: jsonb('etapas')
			.notNull()
			.default(sql`'{}'::jsonb`),
		quien: text('quien').notNull(),
		creado: creado()
	},
	(t) => [
		index('validacion_ejercicios_campana').on(t.campana),
		uniqueIndex('validacion_ejercicios_anterior').on(t.anterior)
	]
);

/*
 * La evidencia de cada fila del ejercicio. Una fila sin evidencia está «Pending» y no se
 * guarda. «origen» es el conector que la trajo (entrada.ts); «importada», un fichero local.
 */
export const validacionEvidencias = pgTable(
	'validacion_evidencias',
	{
		ejercicio: uuid('ejercicio')
			.notNull()
			.references(() => validacionEjercicios.id, { onDelete: 'cascade' }),
		indice: smallint('indice').notNull(),
		estado: text('estado').notNull(),
		referencia: text('referencia').notNull(),
		hora: text('hora').notNull(),
		importada: boolean('importada').notNull().default(false),
		origen: text('origen'),
		faltan: jsonb('faltan').$type<string[]>(),
		quien: text('quien').notNull(),
		cuando: timestamp('cuando', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [primaryKey({ columns: [t.ejercicio, t.indice] })]
);

/* Un fallo de una fila con su responsable, hasta que una repetición lo cierra o se acepta. */
export const validacionHallazgos = pgTable(
	'validacion_hallazgos',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		ejercicio: uuid('ejercicio')
			.notNull()
			.references(() => validacionEjercicios.id, { onDelete: 'cascade' }),
		fila: smallint('fila').notNull(),
		objeto: text('objeto').notNull(),
		causa: text('causa').notNull(),
		recomendacion: text('recomendacion').notNull(),
		responsable: text('responsable').notNull(),
		fecha: text('fecha').notNull(),
		estado: text('estado').notNull(),
		repeticion: uuid('repeticion').references(() => validacionEjercicios.id),
		motivo: text('motivo'),
		creado: creado()
	},
	(t) => [uniqueIndex('validacion_hallazgos_fila').on(t.ejercicio, t.fila)]
);

/* El perfil de entorno de una ficha del catálogo: uno por ficha y entorno. */
export const validacionPerfiles = pgTable(
	'validacion_perfiles',
	{
		ficha: text('ficha').notNull(),
		entorno: text('entorno').notNull(),
		perfil: jsonb('perfil').notNull(),
		cambiado: timestamp('cambiado', { withTimezone: true }).notNull().defaultNow()
	},
	(t) => [primaryKey({ columns: [t.ficha, t.entorno] })]
);

/* Las ejecuciones del registro CSV de Invoke-AtomicRedTeam, sin IP, usuario ni proceso. */
export const validacionAtomic = pgTable(
	'validacion_atomic',
	{
		campana: uuid('campana')
			.notNull()
			.references(() => validacionCampanas.id, { onDelete: 'cascade' }),
		hora: text('hora').notNull(),
		tecnica: text('tecnica').notNull(),
		numero: text('numero').notNull(),
		nombre: text('nombre').notNull(),
		equipo: text('equipo').notNull(),
		guid: text('guid').notNull(),
		salida: text('salida').notNull(),
		creado: creado()
	},
	(t) => [primaryKey({ columns: [t.campana, t.guid, t.equipo, t.hora] })]
);

/* Una operación de CALDERA leída de su informe o registro de eventos (caldera.ts). */
export const validacionCaldera = pgTable(
	'validacion_caldera',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		campana: uuid('campana')
			.notNull()
			.references(() => validacionCampanas.id, { onDelete: 'cascade' }),
		operacion: jsonb('operacion').notNull(),
		creado: creado()
	},
	(t) => [index('validacion_caldera_campana').on(t.campana)]
);

/*
 * Registro exacto de la simulación (docs/diseno/simulacion-registro.md): cada acción de cada
 * técnica de un ejercicio, para entregar al SOC. Solo crece y va encadenado con hash por
 * ejercicio; n, hash_anterior, hash y recibido los pone la base (trigger
 * simulacion_registro_encadenar, migración 0100), no la aplicación. «accion» es Accion de
 * lib/validacion/registro.ts sin secretos.
 */
export const simulacionRegistro = pgTable(
	'simulacion_registro',
	{
		ejercicio: uuid('ejercicio').notNull(),
		n: integer('n').notNull(),
		accionId: uuid('accion_id').notNull(),
		recibido: timestamp('recibido', { withTimezone: true }).notNull().defaultNow(),
		accion: jsonb('accion').notNull(),
		hashAnterior: text('hash_anterior').notNull().default(''),
		hash: text('hash').notNull().default('')
	},
	(t) => [
		primaryKey({ columns: [t.ejercicio, t.n] }),
		uniqueIndex('simulacion_registro_accion').on(t.ejercicio, t.accionId)
	]
);

/* El alcance autorizado de la fase 4 (lib/validacion/alcance-simulacion.ts lo comprueba). Aquí
 * y no allí, porque la edición Community quita lib/validacion y el esquema se queda. */
export type CuentaAlcance = { usuario: string; dominio: string; claveCifrada?: string };
export type AlcanceSimulacion = {
	rangos: string[];
	puertos: number[];
	destinos: string[];
	cuentas: CuentaAlcance[];
	tecnicas: string[];
};

/*
 * El lanzamiento del simulador para un ejercicio de Validation (docs/diseno/simulador.md y
 * simulacion-adversarios.md, Seguridad): uno por ejercicio. Pasa por ensayado (lo que haría,
 * sin hacerlo) → pedido (un administrador con MFA) → lanzado (lo confirma OTRO con MFA y se
 * lanza en ese momento) → parado o terminado. «huella» ata la aprobación al ensayo: si el
 * alcance cambia entre medias, no se lanza. «simulacion» es el id del ejercicio de
 * simulacion.ts (el que llevan los eventos y la marca de Sentinel).
 */
export type EnsayoSimulacion = {
	prueba: string;
	nombre: string;
	tecnica: { id: string; nombre: string };
	forma: string;
	sensor: string;
	trampas: { id: string; nombre: string; donde: string }[];
	minutos: number;
	expectativas: { etapa: string; plazoMin?: number }[];
	/* Fase 4: el alcance aprobado; las contraseñas, solo cifradas con la clave del nodo. */
	alcance?: AlcanceSimulacion;
};
export type LecturaSimulacion = { cuando: string; error?: string; n?: number };
export const validacionLanzamientos = pgTable('validacion_lanzamientos', {
	ejercicio: uuid('ejercicio')
		.primaryKey()
		.references(() => validacionEjercicios.id, { onDelete: 'cascade' }),
	estado: text('estado').notNull(),
	ensayo: jsonb('ensayo').$type<EnsayoSimulacion>().notNull(),
	huella: text('huella').notNull(),
	ensayado: timestamp('ensayado', { withTimezone: true }).notNull(),
	ensayadoPor: text('ensayado_por').notNull(),
	pedidaOid: text('pedida_oid'),
	pedidaPor: text('pedida_por'),
	pedida: timestamp('pedida', { withTimezone: true }),
	decididaPor: text('decidida_por'),
	decidida: timestamp('decidida', { withTimezone: true }),
	simulacion: uuid('simulacion'),
	marca: text('marca'),
	desde: timestamp('desde', { withTimezone: true }),
	hasta: timestamp('hasta', { withTimezone: true }),
	ip: text('ip'),
	lecturas: jsonb('lecturas')
		.$type<{ sentinel?: LecturaSimulacion; defender?: LecturaSimulacion }>()
		.notNull()
		.default(sql`'{}'::jsonb`),
	/*
	 * Los productos de detección que tenía el cliente al lanzarlo (SondeoDetectores de
	 * lib/validacion/detectores.ts, que no va en la Community): null si no se había mirado.
	 */
	detectores: jsonb('detectores').$type<{ cuando: string } & Record<string, unknown>>()
});

/*
 * Lo que trajeron Sentinel y Defender de la ventana de un lanzamiento: una fila por referencia.
 * «tipo»: registro (telemetría), alerta o incidente. «base»: por qué casó (ip, marca, cuenta…).
 */
export const validacionEvidenciasAuto = pgTable(
	'validacion_evidencias_auto',
	{
		ejercicio: uuid('ejercicio')
			.notNull()
			.references(() => validacionEjercicios.id, { onDelete: 'cascade' }),
		origen: text('origen').notNull(),
		referencia: text('referencia').notNull(),
		tipo: text('tipo').notNull(),
		nombre: text('nombre').notNull(),
		hora: text('hora').notNull(),
		base: jsonb('base').$type<string[]>().notNull(),
		creado: creado()
	},
	(t) => [primaryKey({ columns: [t.ejercicio, t.origen, t.referencia] })]
);

/*
 * Una serie semanal de Validation (fase 6, validacion/programacion.ts): repite cada semana un
 * ejercicio ya lanzado con el mismo alcance. Lleva su propia aprobación doble (pide un
 * administrador con segundo factor y aprueba OTRO): pedida → activa → parada, o rechazada o
 * caducada. «ultimo» es el último ejercicio de la cadena (anterior → repetición); «comparado», el
 * último que ya se comparó con su anterior para avisar si detectó menos.
 */
export const validacionSemanales = pgTable(
	'validacion_semanales',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		origen: uuid('origen')
			.notNull()
			.references(() => validacionEjercicios.id, { onDelete: 'cascade' }),
		ultimo: uuid('ultimo')
			.notNull()
			.references(() => validacionEjercicios.id, { onDelete: 'cascade' }),
		estado: text('estado').notNull(),
		ensayo: jsonb('ensayo').$type<EnsayoSimulacion>().notNull(),
		huella: text('huella').notNull(),
		pedidaOid: text('pedida_oid').notNull(),
		pedidaPor: text('pedida_por').notNull(),
		pedida: timestamp('pedida', { withTimezone: true }).notNull(),
		decididaPor: text('decidida_por'),
		decidida: timestamp('decidida', { withTimezone: true }),
		proximo: timestamp('proximo', { withTimezone: true }),
		comparado: uuid('comparado'),
		creado: creado()
	},
	(t) => [index('validacion_semanales_estado').on(t.estado)]
);

/*
 * Pruebas de Atomic en un equipo del cliente por Intune (simulación, fase 5:
 * docs/diseno/simulacion-intune.md). Los grupos de Entra donde se pueden lanzar: los pide un
 * administrador y los aprueba OTRO, los dos con el segundo factor reciente, con motivo y
 * caducidad. Uno vivo (pendiente o aprobado) por destino y grupo.
 */
export const simulacionGruposIntune = pgTable(
	'simulacion_grupos_intune',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		destino: text('destino')
			.notNull()
			.references(() => destinos.id, { onDelete: 'cascade' }),
		grupo: text('grupo').notNull(),
		grupoNombre: text('grupo_nombre').notNull(),
		motivo: text('motivo').notNull(),
		estado: text('estado', {
			enum: ['pendiente', 'aprobado', 'rechazado', 'caducado', 'retirado']
		}).notNull(),
		pedidaOid: text('pedida_oid').notNull(),
		pedidaPor: text('pedida_por').notNull(),
		pedida: timestamp('pedida', { withTimezone: true }).notNull(),
		decididaPor: text('decidida_por'),
		decidida: timestamp('decidida', { withTimezone: true }),
		caduca: timestamp('caduca', { withTimezone: true })
	},
	(t) => [
		uniqueIndex('simulacion_grupos_intune_vivo')
			.on(t.destino, t.grupo)
			.where(sql`${t.estado} in ('pendiente', 'aprobado')`)
	]
);

/*
 * Cada prueba lanzada en un equipo: el script de Intune que la lleva (primero el de ejecutar,
 * después el de limpiar en el mismo script) y lo que Intune dice del equipo. «limpiar_antes»:
 * si nadie la limpia, la consola lanza la limpieza sola a esa hora.
 */
export const simulacionIntune = pgTable(
	'simulacion_intune',
	{
		id: uuid('id').primaryKey().defaultRandom(),
		ejercicio: uuid('ejercicio')
			.notNull()
			.references(() => validacionEjercicios.id, { onDelete: 'cascade' }),
		grupo: uuid('grupo')
			.notNull()
			.references(() => simulacionGruposIntune.id, { onDelete: 'cascade' }),
		prueba: text('prueba').notNull(),
		huella: text('huella').notNull(),
		equipo: text('equipo').notNull(),
		marca: text('marca').notNull().unique(),
		script: text('script'),
		estado: text('estado', {
			enum: ['lanzada', 'ejecutada', 'fallida', 'limpiando', 'limpia', 'sin-confirmar']
		}).notNull(),
		lanzadaPor: text('lanzada_por').notNull(),
		lanzada: timestamp('lanzada', { withTimezone: true }).notNull(),
		ejecutada: timestamp('ejecutada', { withTimezone: true }),
		resultado: text('resultado'),
		limpiarAntes: timestamp('limpiar_antes', { withTimezone: true }).notNull(),
		limpiezaPor: text('limpieza_por'),
		limpieza: timestamp('limpieza', { withTimezone: true }),
		limpiada: timestamp('limpiada', { withTimezone: true }),
		error: text('error'),
		/* Los detectores que había al lanzarla (validacion/detectores.ts), como en validacion_lanzamientos. */
		detectores: jsonb('detectores')
	},
	(t) => [index('simulacion_intune_ejercicio').on(t.ejercicio)]
);

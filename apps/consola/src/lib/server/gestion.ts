// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Gestión del día a día del nodo: sensores, estado de las trampas y lectura
 * de la auditoría. Toda escritura deja su línea en auditoría, en la misma
 * transacción.
 */
import { revocarCertificados } from './ca-sensores';
import { porDireccion } from '#lib/red.ts';
import { createHash, randomBytes } from 'node:crypto';
import { and, asc, desc, eq, ilike, inArray, isNotNull, isNull, ne, or, sql } from 'drizzle-orm';
import { EJECUTORES } from '@sugardaddy/contrato';
import { avisosSensor, resumenMotor } from '#lib/capacidades.ts';
import { avisoDeCompatibilidad, HECHO_COMPATIBILIDAD } from '#lib/compatibilidad.ts';
import type { Entorno } from '#lib/entorno.ts';
import { trasHecho, trasParar, trasQuitado, trasRetirar } from './colocacion';
import { marcarColocada, marcarRetirada, marcarRetirando } from './colocaciones';
import { db, schema as s } from './db';
import { cancelarRotacion } from './rotacion-manual';
import { clavesCredencial } from './credenciales';
import { enmascararLinea } from './credenciales-protegidas';
import { insertarDestino, type Tx } from './destinos';
import { ipPublicaSensor } from './ip-publica-sensor';

const LATIDO_MAXIMO = 5 * 60_000;
const hashToken = (t: string) => createHash('sha256').update(t).digest('hex');

/* Por su valor (10.50.0.4 antes que 10.50.0.10) y con un tope, que es para una fila de tabla. */
const direccionesDe = (v: unknown): string[] =>
	Array.isArray(v)
		? v
				.filter((x): x is string => typeof x === 'string')
				.sort(porDireccion)
				.slice(0, 16)
		: [];

export async function sensores() {
	const ahora = Date.now();
	/*
	 * La cuarentena de todos, en una sola pasada agrupada: antes eran dos recuentos
	 * por sensor, y con mucha cuarentena (duplicados) Sensors e Inicio esperaban.
	 */
	const cuarentenas = db
		.select({
			sensor: s.cuarentena.sensor,
			cuarentena: sql<number>`(count(*) filter (where not ${s.cuarentena.duplicado}))::int`.as(
				'cuarentena'
			),
			duplicados: sql<number>`(count(*) filter (where ${s.cuarentena.duplicado}))::int`.as(
				'duplicados'
			)
		})
		.from(s.cuarentena)
		.groupBy(s.cuarentena.sensor)
		.as('cuarentenas');
	const filas = await db
		.select({
			id: s.sensores.id,
			nombre: s.sensores.nombre,
			red: s.sensores.red,
			redNombre: s.sensores.redNombre,
			vlan: s.sensores.vlan,
			entorno: s.sensores.entorno,
			registrarPropio: s.sensores.registrarPropio,
			ultimoLatido: s.sensores.ultimoLatido,
			remoto: s.sensores.remoto,
			direccion: s.sensores.direccion,
			version: s.sensores.version,
			versionAgente: s.sensores.versionAgente,
			consolaIp: s.sensores.consolaIp,
			retirado: s.sensores.retirado,
			configuracion: s.sensores.configuracion,
			registroPrivado: s.sensores.registroPrivado,
			capacidades: s.sensores.capacidades,
			/*
			 * "sensores"."id" con su tabla: en una consulta de una sola tabla,
			 * drizzle escribe ${s.sensores.id} como "id" a secas, y dentro de la
			 * subconsulta sería el id de la otra tabla.
			 */
			trampas: sql<number>`(select count(*)::int from ${s.trampas} x where x.sensor = "sensores"."id")`,
			/* Lo apartado que es una anomalía; los duplicados (el mismo evento leído otra vez) aparte. */
			cuarentena: sql<number>`coalesce(${cuarentenas.cuarentena}, 0)`.mapWith(Number),
			duplicados: sql<number>`coalesce(${cuarentenas.duplicados}, 0)`.mapWith(Number),
			rupturas: sql<number>`(select count(*)::int from ${s.rupturas} r where r.sensor = "sensores"."id")`
		})
		.from(s.sensores)
		.leftJoin(cuarentenas, eq(cuarentenas.sensor, s.sensores.id))
		/* Los retirados (se quitaron, pero su historia se conserva), al final. */
		.orderBy(sql`${s.sensores.retirado} is not null`, s.sensores.creado);
	/* Del motor y los hechos que cuenta el sensor, solo lo que se enseña. */
	return filas.map(({ capacidades, direccion, ...f }) => {
		/* Las IP de su máquina, tal como las cuenta el propio sensor (hecho red.direcciones). */
		const ips = direccionesDe(capacidades?.hechos?.['red.direcciones']?.valor);
		return {
			...f,
			ultimoLatido: f.ultimoLatido?.toISOString() ?? null,
			retirado: f.retirado?.toISOString() ?? null,
			/* Uno retirado no está «en línea» aunque latiera hace un minuto: ya no puede entrar. */
			vivo: !f.retirado && !!f.ultimoLatido && ahora - f.ultimoLatido.getTime() < LATIDO_MAXIMO,
			motor: resumenMotor(capacidades?.motor),
			avisos: avisosSensor(capacidades),
			/* Lo que el propio agente dice de si encaja con esta consola (hecho sensor.compatibilidad). */
			compatibilidad: avisoDeCompatibilidad(
				capacidades?.hechos?.[HECHO_COMPATIBILIDAD],
				!!f.retirado
			),
			ips,
			/* Por dónde se le ve desde internet, si se sabe (ip-publica-sensor.ts). */
			ipPublica: ipPublicaSensor(ips, direccion, capacidades?.hechos?.['red.ipPublica']?.valor)
		};
	});
}

/*
 * «Instalar un sensor aquí» en un destino que ya no puede recibirlo: no
 * existe, se ha dado de baja o ya tiene sensor (quizá otra persona acaba de
 * instalarle uno).
 */
export class DestinoNoDisponible extends Error {
	constructor() {
		super('That target already has a sensor or has been removed. Reload the page.');
	}
}

/*
 * El token se enseña una vez y no se guarda: solo su hash. El sensor nace
 * con su destino, en la misma transacción: uno nuevo, una máquina con el id
 * del sensor (o con sufijo, si ese id ya es de otro destino) o, con
 * «destino», ese destino sin sensor («Instalar un sensor aquí»), sin crear
 * otro. null: ya hay un sensor con ese id.
 */
export async function crearSensor(
	quien: string,
	v: {
		id: string;
		nombre: string;
		red: string | null;
		vlan: number | null;
		remoto?: boolean;
		/* Dónde está su red, si ya se sabe al darlo de alta (lib/entorno.ts). */
		entorno?: Entorno | null;
		/* En qué IP ve a la consola su máquina, si no resuelve su nombre (sensores-remotos.ts). */
		consolaIp?: string | null;
	},
	destino?: string
) {
	const token = randomBytes(32).toString('base64url');
	return db.transaction(async (tx) => {
		const [f] = await tx
			.insert(s.sensores)
			.values({ ...v, claveHash: hashToken(token) })
			.onConflictDoNothing()
			.returning();
		if (!f) return null;
		let d: string;
		if (destino) {
			const [x] = await tx
				.update(s.destinos)
				.set({ sensor: v.id })
				.where(
					and(eq(s.destinos.id, destino), isNull(s.destinos.sensor), eq(s.destinos.activo, true))
				)
				.returning({ id: s.destinos.id });
			if (!x) throw new DestinoNoDisponible();
			d = x.id;
		} else
			d = await insertarDestino(tx, {
				base: v.id,
				nombre: v.nombre,
				tipo: 'maquina',
				sensor: v.id
			});
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'sensor enrolled', detalle: { ...v, destino: d } });
		return token;
	});
}

/* La red y la VLAN de un sensor, cuando se indican o cambian. false si no existe. */
export async function cambiarRed(
	quien: string,
	id: string,
	v: { red: string | null; vlan: number | null; redNombre?: string | null }
) {
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.sensores)
			.set(v)
			/* Uno retirado no corre: su red se queda como estaba. */
			.where(and(eq(s.sensores.id, id), isNull(s.sensores.retirado)))
			.returning({ id: s.sensores.id });
		if (!f) return false;
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'sensor network changed', detalle: { id, ...v } });
		return true;
	});
}

/*
 * El nombre de una red (el mapa del despliegue): el de todos sus sensores, que
 * es por lo que se agrupan. Nulo: se enseña por su rango.
 */
export async function nombrarRed(quien: string, sensores: string[], nombre: string | null) {
	await db.transaction(async (tx) => {
		await tx.update(s.sensores).set({ redNombre: nombre }).where(inArray(s.sensores.id, sensores));
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'network name changed', detalle: { sensores, nombre } });
	});
}

/*
 * El entorno de un sensor (dentro | perimetro-web | aislada | null), el defecto
 * de todas sus trampas (lib/entorno.ts). Decide qué respuesta tiene sentido, así
 * que queda en la auditoría.
 */
export async function cambiarEntorno(quien: string, id: string, entorno: Entorno | null) {
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.sensores)
			.set({ entorno })
			/* Uno retirado no corre: sus ajustes se quedan como estaban. */
			.where(and(eq(s.sensores.id, id), isNull(s.sensores.retirado)))
			.returning({ id: s.sensores.id });
		if (!f) return false;
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'sensor environment changed', detalle: { id, entorno } });
		return true;
	});
}

/*
 * Si se registra lo que viene de la propia máquina del sensor. Queda en la auditoría:
 * apagado, alguien que ya esté dentro de esa máquina toca sus trampas sin que conste.
 */
export async function cambiarRegistrarPropio(quien: string, id: string, registrar: boolean) {
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.sensores)
			.set({ registrarPropio: registrar })
			/* Uno retirado no corre: sus ajustes se quedan como estaban. */
			.where(and(eq(s.sensores.id, id), isNull(s.sensores.retirado)))
			.returning({ id: s.sensores.id });
		if (!f) return false;
		await tx.insert(s.auditoria).values({
			quien,
			accion: registrar
				? 'sensor own-machine recording enabled'
				: 'sensor own-machine recording disabled',
			detalle: { id }
		});
		return true;
	});
}

/*
 * El entorno de un honeypot concreto (dentro | perimetro-web | aislada | null),
 * que afina el de su sensor: gana lo más específico (lib/entorno.ts). null = que
 * herede del sensor. Decide qué respuesta tiene sentido, así que queda en la
 * auditoría. false si la trampa ya no existe.
 */
export async function cambiarEntornoTrampa(quien: string, id: string, entorno: Entorno | null) {
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.trampas)
			.set({ entorno })
			.where(eq(s.trampas.id, id))
			.returning({ id: s.trampas.id });
		if (!f) return false;
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'decoy environment changed', detalle: { id, entorno } });
		return true;
	});
}

/*
 * La red y la VLAN que detectó el instalador en la máquina de un sensor: solo
 * si aún no tiene ninguna (lo escrito en Sensores manda). false si no se guarda.
 */
export async function redDetectada(id: string, v: { red: string | null; vlan: number | null }) {
	if (!v.red && !v.vlan) return false;
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.sensores)
			.set(v)
			.where(and(eq(s.sensores.id, id), isNull(s.sensores.red), isNull(s.sensores.vlan)))
			.returning({ id: s.sensores.id });
		if (!f) return false;
		await tx
			.insert(s.auditoria)
			.values({ quien: `sensor ${id}`, accion: 'sensor network detected', detalle: { id, ...v } });
		return true;
	});
}

/* Un token nuevo invalida el anterior al instante: para cuando se sospecha que se ha filtrado. */
export async function regenerarToken(quien: string, id: string) {
	const token = randomBytes(32).toString('base64url');
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.sensores)
			.set({ claveHash: hashToken(token), claveHashSiguiente: null, claveSiguienteDesde: null })
			.where(eq(s.sensores.id, id))
			.returning();
		if (!f) return null;
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: 'sensor token regenerated', detalle: { id } });
		return token;
	});
}

/*
 * Rotación verificada: un token nuevo que convive con el anterior hasta que el
 * sensor llega con él (sensor.ts, sensorDe, lo estrena y retira el anterior).
 * Es lo que usa el instalador: si la reinstalación no termina, el sensor que
 * estaba funcionando sigue dentro con el suyo. Pedir otro sustituye al que
 * estaba pendiente. Para cortar ya, regenerarToken.
 */
export async function prepararToken(quien: string, id: string) {
	const token = randomBytes(32).toString('base64url');
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.sensores)
			.set({ claveHashSiguiente: hashToken(token), claveSiguienteDesde: new Date() })
			.where(eq(s.sensores.id, id))
			.returning();
		if (!f) return null;
		await tx.insert(s.auditoria).values({
			quien,
			accion: 'sensor token issued',
			detalle: { id, nota: 'the previous one stays valid until the sensor uses the new one' }
		});
		return token;
	});
}

/*
 * Solo se retira un sensor sin trampas: primero se retiran ellas, para que no
 * queden contenedores huérfanos. Cuentan las de contenedor y también las
 * manuales cuya señal recibe (trampas.sensor).
 */
export async function retirarSensor(quien: string, id: string) {
	return db.transaction(async (tx) => {
		const [{ n }] = await tx
			.select({ n: sql<number>`count(*)::int` })
			.from(s.trampas)
			.where(eq(s.trampas.sensor, id));
		if (n > 0) return 'tiene trampas';
		/* Ya retirado: no hay nada más que quitarle, y su fecha de retirada es la primera. */
		const [ya] = await tx
			.select({ retirado: s.sensores.retirado })
			.from(s.sensores)
			.where(eq(s.sensores.id, id));
		if (ya?.retirado) return 'desactivado';
		/* Lo que entregó, también en cuarentena o como ruptura, es historia de su cadena. */
		const [{ e }] = await tx
			.select({
				e: sql<number>`(select count(*) from ${s.eventos} where ${s.eventos.sensor} = ${id})
					+ (select count(*) from ${s.cuarentena} where ${s.cuarentena.sensor} = ${id})
					+ (select count(*) from ${s.rupturas} where ${s.rupturas.sensor} = ${id})`.mapWith(Number)
			})
			.from(sql`(select 1) as uno`);
		/*
		 * Con eventos registrados no se borra: la cadena de eventos tiene que
		 * seguir verificable. Se le invalida el token. Su destino se queda con
		 * él, igual que el sensor sigue en Sensores: si se borrara, el arranque
		 * se lo volvería a crear (un sensor sin destino es uno que dio de alta
		 * una consola anterior), y si se reinstala, sigue valiendo.
		 */
		if (e > 0) {
			/*
			 * Queda marcado como retirado: Sensores lo enseña aparte y deja de contar
			 * como un sensor caído. También se le quita el token que tuviera a medio
			 * estrenar y sus líneas de instalación sin usar: con una de ellas volvería
			 * a entrar sin que nadie lo diera de alta otra vez.
			 */
			await tx
				.update(s.sensores)
				.set({
					claveHash: hashToken(randomBytes(32).toString('base64url')),
					claveHashSiguiente: null,
					claveSiguienteDesde: null,
					retirado: new Date()
				})
				.where(eq(s.sensores.id, id));
			await tx.delete(s.instaladoresSensor).where(eq(s.instaladoresSensor.sensor, id));
			/* Y su certificado de cliente (docs/diseno/mtls-sensores.md). */
			await revocarCertificados(tx, id);
			await tx.insert(s.auditoria).values({ quien, accion: 'sensor deactivated', detalle: { id } });
			return 'desactivado';
		}
		/*
		 * Su destino se borra, salvo que tenga trampas (manuales, con la señal en
		 * otro sensor): entonces se queda sin sensor, con ellas. Bloqueado antes
		 * de contar, para que no entre una trampa entre la cuenta y el borrado.
		 */
		const [d] = await tx
			.select({ id: s.destinos.id })
			.from(s.destinos)
			.where(eq(s.destinos.sensor, id))
			.for('update');
		let destinoQueda = false;
		if (d) {
			const [{ t }] = await tx
				.select({ t: sql<number>`count(*)::int` })
				.from(s.trampas)
				.where(eq(s.trampas.destino, d.id));
			destinoQueda = t > 0;
			if (destinoQueda)
				await tx.update(s.destinos).set({ sensor: null }).where(eq(s.destinos.id, d.id));
			else await tx.delete(s.destinos).where(eq(s.destinos.id, d.id));
		}
		await tx.delete(s.instaladoresSensor).where(eq(s.instaladoresSensor.sensor, id));
		await tx.delete(s.sensores).where(eq(s.sensores.id, id));
		await tx.insert(s.auditoria).values({
			quien,
			accion: 'sensor removed',
			detalle: { id, ...(d ? { destino: d.id, destinoQueda } : {}) }
		});
		return 'retirado';
	});
}

/*
 * Dar de alta otra vez, con el mismo identificador, un sensor remoto retirado:
 * vuelve a Sensores con su historia (sus eventos y su cadena siguen siendo los
 * suyos) y con el nombre y el sitio que se indiquen ahora. No recibe token aquí:
 * sigue con uno que nadie tiene hasta que su instalador le entrega el nuevo
 * (prepararToken). false si no hay un sensor remoto retirado con ese id.
 */
export async function reactivarSensor(
	quien: string,
	v: { id: string; nombre: string; entorno?: Entorno | null; consolaIp?: string | null }
) {
	return db.transaction(async (tx) => {
		const [f] = await tx
			.update(s.sensores)
			.set({
				retirado: null,
				nombre: v.nombre,
				consolaIp: v.consolaIp ?? null,
				/* Sin indicar, se queda con el sitio que tenía. */
				...(v.entorno ? { entorno: v.entorno } : {}),
				/* Lo que contaba su máquina de antes ya no vale: puede ser otra. */
				ultimoLatido: null,
				capacidades: null,
				configuracion: null
			})
			.where(
				and(eq(s.sensores.id, v.id), isNotNull(s.sensores.retirado), eq(s.sensores.remoto, true))
			)
			.returning({ id: s.sensores.id });
		if (!f) return false;
		await tx.insert(s.auditoria).values({ quien, accion: 'sensor re-enrolled', detalle: v });
		return true;
	});
}

/*
 * Parar o reanudar una trampa. El sensor lo aplica en su siguiente consulta
 * del plan: una trampa parada sale del plan y su contenedor se retira, así
 * que queda por colocar (§8.1). Al reanudarla vuelve al plan y la deja puesta
 * el primer estado limpio de su sensor. Solo se para lo que su ejecutor sabe
 * pausar (contenedor@1): lo sembrado a mano en una máquina no se pausa
 * (§6.3), se retira. Tampoco se para una trampa que recibe la señal de otras
 * (§8.4): su contenedor desaparecería y lo sembrado que apunta a ella dejaría
 * de avisar. Devuelve los nombres de esas otras.
 */
export async function cambiarTrampa(
	quien: string,
	id: string,
	activo: boolean
): Promise<'hecho' | 'no-existe' | 'no-se-para' | { dependientes: string[] }> {
	return db.transaction(async (tx) => {
		/* Bloqueada: dar de alta una que apunte a esta espera a que acabe, y al revés. */
		const [f] = await tx.select().from(s.trampas).where(eq(s.trampas.id, id)).for('update');
		if (!f) return 'no-existe';
		if (!activo && !EJECUTORES[f.ejecutor]?.pausable) return 'no-se-para';
		if (!activo) {
			const dependientes = await dependientesDeTrampa(tx, id);
			if (dependientes.length) return { dependientes };
		}
		await tx
			.update(s.trampas)
			.set({ activo, ...(activo ? {} : trasParar(f, new Date())) })
			.where(eq(s.trampas.id, id));
		await tx
			.insert(s.auditoria)
			.values({ quien, accion: activo ? 'decoy resumed' : 'decoy stopped', detalle: { id } });
		return 'hecho';
	});
}

/*
 * Las que reciben su señal de esta (senal_trampa), por nombre: lo sembrado que
 * apunta a ella. Las que ya se están retirando no cuentan: quien las retira ya
 * sabe que se van (reapuntar.ts las deja así al llevarlas a otra trampa).
 */
async function dependientesDeTrampa(tx: Tx, id: string) {
	const filas = await tx
		.select({ nombre: s.trampas.nombre })
		.from(s.trampas)
		.where(and(eq(s.trampas.senalTrampa, id), ne(s.trampas.colocacion, 'retirando')))
		.orderBy(asc(s.trampas.nombre));
	return filas.map((x) => x.nombre);
}

/* La huella de los pasos de una trampa a mano, para la auditoría. */
const huella = (f: typeof s.trampas.$inferSelect) => (f.manual ? { pasos: f.manual.sha256 } : {});

/*
 * Borra la trampa y lo deja en la auditoría: sus eventos se quedan, que son historia, y su
 * inventario de colocaciones también, cerrado con quién la retiró (D7).
 */
export async function borrarTrampa(
	tx: Tx,
	quien: string,
	f: typeof s.trampas.$inferSelect,
	por: 'manual' | 'caducada' | 'trampa-retirada' = 'trampa-retirada'
) {
	await marcarRetirada(tx, f.id, por);
	await tx.delete(s.trampas).where(eq(s.trampas.id, f.id));
	await tx.insert(s.auditoria).values({
		quien,
		accion: 'decoy removed',
		detalle: { id: f.id, modulo: f.modulo, sensor: f.sensor, destino: f.destino, ...huella(f) }
	});
}

/*
 * Retirar (§8.1, §8.4). Con retirada automática (contenedor@1), se borra la
 * fila y el sensor quita el contenedor en su siguiente plan; sus eventos se
 * quedan, que son historia y forman parte de la cadena. Con retirada
 * confirmada (manual@1), queda «retirando» con los pasos de retirada que se
 * guardaron al generarla, hasta que alguien diga que ya la ha quitado
 * (trampaQuitada). No se retira una trampa que recibe la señal de otras (las
 * que la tienen en senal_trampa): lo sembrado que apunta a ella dejaría de
 * avisar. Devuelve los nombres de esas otras, para decir cuáles retirar
 * primero.
 */
export async function retirarTrampa(
	quien: string,
	id: string
): Promise<
	'retirada' | 'retirando' | 'retirando-conector' | 'no-existe' | { dependientes: string[] }
> {
	return db.transaction(async (tx) => {
		/* Bloqueada: dar de alta una que apunte a esta espera a que acabe, y al revés. */
		const [f] = await tx.select().from(s.trampas).where(eq(s.trampas.id, id)).for('update');
		if (!f) return 'no-existe';
		const dependientes = await dependientesDeTrampa(tx, id);
		if (dependientes.length) return { dependientes };
		/*
		 * Una rotación a mano a medias se cancela: lo que se retira es lo puesto, con sus pasos
		 * de retirar (rotacion-manual.ts). El token nuevo deja de existir.
		 */
		await cancelarRotacion(tx, quien, id);
		/*
		 * La de un conector (graph@1): queda «retirando» y la quita la consola por la conexión
		 * del tenant (conector-ficheros.ts, enseguida y, si falla, cada pocos minutos); al
		 * quitarla, se borra la fila. Nunca se borra sin haber quitado lo que colocó.
		 */
		if (EJECUTORES[f.ejecutor]?.clase === 'conector') {
			if (f.colocacion !== 'retirando') {
				await tx
					.update(s.trampas)
					.set({
						colocacion: 'retirando',
						colocacionMotivo: 'conector.retirando',
						colocacionCuando: new Date()
					})
					.where(eq(s.trampas.id, id));
				await marcarRetirando(tx, id);
				await tx.insert(s.auditoria).values({
					quien,
					accion: 'decoy being removed',
					detalle: { id, modulo: f.modulo, destino: f.destino, ...huella(f) }
				});
			}
			return 'retirando-conector';
		}
		const retirada =
			EJECUTORES[f.ejecutor]?.retirada === 'confirmada' ? 'confirmada' : 'automatica';
		const r = trasRetirar(f, retirada, new Date());
		if (r === 'borrar') {
			await borrarTrampa(tx, quien, f);
			return 'retirada';
		}
		if (Object.keys(r).length) {
			await tx.update(s.trampas).set(r).where(eq(s.trampas.id, id));
			await marcarRetirando(tx, id);
			await tx.insert(s.auditoria).values({
				quien,
				accion: 'decoy being removed',
				detalle: { id, modulo: f.modulo, destino: f.destino, ...huella(f) }
			});
		}
		return 'retirando';
	});
}

/*
 * «Ya lo he quitado» (manual@1): quien ha seguido los pasos de retirada dice
 * que ya no queda nada en el destino. Solo desde «retirando»; entonces se
 * borra la fila, como al retirar una de contenedor.
 */
export async function trampaQuitada(
	quien: string,
	id: string
): Promise<'retirada' | 'no-existe' | 'no-retirando' | { dependientes: string[] }> {
	return db.transaction(async (tx) => {
		const [f] = await tx.select().from(s.trampas).where(eq(s.trampas.id, id)).for('update');
		if (!f) return 'no-existe';
		if (trasQuitado(f) !== 'borrar') return 'no-retirando';
		const dependientes = await dependientesDeTrampa(tx, id);
		if (dependientes.length) return { dependientes };
		const caducada = !!f.caduca && f.caduca.getTime() <= Date.now();
		await borrarTrampa(tx, quien, f, caducada ? 'caducada' : 'manual');
		return 'retirada';
	});
}

/*
 * «Ya está hecho» (manual@1): quien ha seguido los pasos dice que está
 * puesta. Queda en la auditoría quién lo dijo y cuándo (la hora de la línea),
 * con la huella de los pasos que siguió. Solo con pasos guardados y desde
 * «por colocar»: una ya puesta, o retirándose, no vuelve atrás.
 */
export async function trampaHecha(
	quien: string,
	id: string
): Promise<'puesta' | 'no-existe' | 'sin-pasos' | 'no-por-colocar'> {
	return db.transaction(async (tx) => {
		const [f] = await tx.select().from(s.trampas).where(eq(s.trampas.id, id)).for('update');
		if (!f) return 'no-existe';
		if (EJECUTORES[f.ejecutor]?.corre !== 'consola' || !f.manual) return 'sin-pasos';
		const c = trasHecho(f, new Date());
		if (!c) return 'no-por-colocar';
		await tx.update(s.trampas).set(c).where(eq(s.trampas.id, id));
		await marcarColocada(tx, id);
		await tx.insert(s.auditoria).values({
			quien,
			accion: 'decoy deployed manually',
			detalle: { id, nombre: f.nombre, destino: f.destino, ...huella(f) }
		});
		return 'puesta';
	});
}

/* Las entradas de auditoría que enseña Audit logs de una vez. */
export const FILAS_AUDITORIA = 300;

/*
 * Las más recientes que casan con el filtro y si hay más que no caben. Se lee una fila de más
 * (limite + 1) en vez de contar: la auditoría solo crece y contar con un ILIKE sobre el detalle
 * es un barrido entero, justo lo que se evita al acotar.
 */
export async function auditoriaPagina(filtro: string, limite = FILAS_AUDITORIA) {
	const f = filtro.trim().replace(/[%_\\]/g, '');
	const filas = await db
		.select()
		.from(s.auditoria)
		.where(
			f
				? or(
						ilike(s.auditoria.quien, `%${f}%`),
						ilike(s.auditoria.accion, `%${f}%`),
						sql`${s.auditoria.detalle}::text ilike ${'%' + f + '%'}`
					)
				: undefined
		)
		.orderBy(desc(s.auditoria.id))
		.limit(limite + 1);
	const hayMas = filas.length > limite;
	return {
		filas: filas.slice(0, limite).map((a) => ({ ...a, cuando: a.cuando.toISOString() })),
		hayMas
	};
}

export async function auditoria(filtro: string, limite = FILAS_AUDITORIA) {
	return (await auditoriaPagina(filtro, limite)).filas;
}

/* Lo último que no pudo guardarse como evento, para revisarlo. */
export async function ultimaCuarentena(limite = 30) {
	const filas = await db
		.select()
		.from(s.cuarentena)
		.orderBy(desc(s.cuarentena.recibido))
		.limit(limite);
	const claves = clavesCredencial();
	return filas.map((f) => ({
		id: f.id,
		sensor: f.sensor,
		motivo: f.motivo,
		/* Lo guardado antes de enmascarar la cuarentena (B-09) se enmascara al leerlo. */
		linea: enmascararLinea(f.linea, claves).slice(0, 4000),
		recibido: f.recibido.toISOString()
	}));
}

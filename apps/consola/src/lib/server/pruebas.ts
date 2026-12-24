// SPDX-License-Identifier: AGPL-3.0-only
/*
 * «Probar» una trampa (docs/diseno/modulo-despliegue.md §8.3). Quien despliega
 * abre una ventana de unos minutos y sigue unos pasos que provocan un evento:
 * los que trae la vía, una conexión a un puerto TCP de la trampa si la vía no
 * trae ninguno, o, si la señal es otra trampa, un script que se ejecuta en el
 * propio destino de lo sembrado. Un evento recibido (reloj de la consola)
 * dentro de la ventana más 2 minutos, que cumpla la marca de la prueba o, si
 * no tiene, venga de una de sus IPs, es de prueba: comprueba la trampa y se
 * ve como los demás, con su etiqueta, pero no pasa al motor de respuesta, no
 * da alerta y no se comparte como indicador.
 *
 * Lo que mira la entrega de eventos (pruebasAbiertas, pruebasDe y
 * anotarPrueba) no lee el catálogo: la marca se guarda ya rellena al abrir
 * la prueba.
 */
import { randomInt } from 'node:crypto';
import { and, desc, eq, inArray, isNotNull, isNull, ne, sql } from 'drizzle-orm';
import { normalizarIp } from './buscar-ip';
import {
	EJECUTORES,
	bloqueDeVariables,
	cumpleMarca,
	formatosDe,
	probar,
	pruebaDeVia,
	puertosPublicados,
	validarParametros,
	variablesDeVia,
	viaDe
} from '@sugardaddy/contrato';
import type {
	CargaContenedor,
	Evento,
	FormatoPasos,
	Honeycosa,
	LenguajeManual,
	Marca,
	PasoGenerado,
	PruebaDeVia,
	Via
} from '@sugardaddy/contrato';
import { honeycosas } from './catalogo';
import {
	comprobarConEvento,
	estadosVisibles,
	type EstadoVisible,
	type FilaColocacion
} from './colocacion';
import { db, schema as s } from './db';
import { destinoDeTrampa, type Bd, type Tx } from './destinos';
import { hechosDe } from './hechos';
import { marcaDeToque } from './toques';

/*
 * Quién abre las pruebas del canario (canario.ts). Sus eventos se marcan aparte
 * (eventos.canario) y la ficha de la trampa no las enseña como su última prueba.
 */
export const QUIEN_CANARIO = 'canary';

/* Tras «hasta» aún cuenta lo que estaba de camino: 2 minutos (§8.3). */
export const MARGEN_MS = 2 * 60_000;
/* La ventana de la prueba genérica, y de una vía que no dice la suya. */
const VENTANA_POR_DEFECTO = 15;
/* Las que se pueden probar: puestas (también degradadas, que pueden seguir recibiendo). */
const PROBABLES: readonly EstadoVisible['estado'][] = ['colocada', 'comprobada', 'degradada'];
/* La dirección de un destino, tal como la admite su formulario: se puede enseñar en una orden. */
const DIRECCION = /^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$/;

const ALFABETO = 'abcdefghijklmnopqrstuvwxyz0123456789';

/* 8 caracteres [a-z0-9] al azar (crypto): lo que hace única cada prueba. */
export function nuevoNonce(): string {
	let n = '';
	for (let i = 0; i < 8; i++) n += ALFABETO[randomInt(ALFABETO.length)];
	return n;
}

/* Vive en buscar-ip.ts (sin base); se reexporta para quien ya lo importa de aquí. */
export { normalizarIp };

/* ---------------------------------------------------------------------------
 * Qué da «Probar» en una trampa
 * ------------------------------------------------------------------------- */

export type FormaPrueba = 'via' | 'generica' | 'destino';

export type ComoProbar =
	| { puede: false; motivo: string; destino?: string }
	| {
			puede: true;
			/*
			 * via: los pasos de su vía (contenedor@1); generica: conectarse a un
			 * puerto TCP suyo; destino: el script de prueba de su vía manual@1, que
			 * se ejecuta en el destino de lo sembrado.
			 */
			forma: FormaPrueba;
			/*
			 * Sin marca, cuenta por la IP: la que diga quien prueba (por defecto, la
			 * del navegador) o, si se prueba desde el destino, la de ese destino.
			 */
			porIp: 'pedir' | 'destino' | null;
			ip: string | null;
			ventanaMin: number;
	  };

/* El destino de una trampa, como lo necesita la prueba. */
export type DestinoDePrueba = { id: string; nombre: string; direccion: string | null };

type Trampa = typeof s.trampas.$inferSelect;

/* La prueba genérica (§8.3): el primer puerto TCP que publica la trampa con sus ajustes. */
function puertoTcp(via: Via, parametros: Record<string, unknown>): number | null {
	const carga = via.carga as Partial<CargaContenedor>;
	if (!carga.contenedor) return null;
	return (
		puertosPublicados({ contenedor: carga.contenedor }, parametros).find(
			(x) => x.protocolo === 'tcp'
		)?.puerto ?? null
	);
}

const sinDireccion = (d: DestinoDePrueba) => ({
	puede: false as const,
	motivo: `Enter the address of ${d.nombre} under Targets to test it.`,
	destino: d.id
});

/*
 * Qué daría «Probar» ahora en una trampa (§8.3), o por qué no se puede: está
 * puesta, su módulo y su vía siguen ahí y hay con qué saber que el evento es
 * de la prueba (una marca o una IP). Pura: recibe lo ya leído. parametros: los
 * de la trampa con los valores por defecto de su módulo.
 */
export function comoProbar(
	t: Pick<Trampa, 'ejecutor' | 'via' | 'manual' | 'senalTrampa'>,
	estado: EstadoVisible | null,
	h: Honeycosa | undefined,
	parametros: Record<string, unknown>,
	d: DestinoDePrueba
): ComoProbar {
	const manual = EJECUTORES[t.ejecutor]?.corre === 'consola';
	if (!estado || !PROBABLES.includes(estado.estado)) {
		const motivo =
			estado?.estado === 'retirando'
				? 'It is being removed: it can no longer be tested.'
				: estado?.estado === 'parada'
					? 'It is paused: resume it to test it.'
					: estado?.estado === 'sin-contacto'
						? 'Its sensor is not responding, so the test would not arrive. Test it again when the sensor responds.'
						: manual
							? 'First deploy it using its steps and click "Mark as deployed".'
							: 'It is not deployed yet: you can test it once its sensor deploys it.';
		return { puede: false, motivo };
	}
	if (manual) {
		const p = t.manual;
		if (!p) return { puede: false, motivo: 'It has no saved steps, so it cannot be tested.' };
		if (!p.marca || !t.senalTrampa) {
			/*
			 * Una honeycosa con baliza (los ficheros vigilados de Windows, las de nube) no tiene trampa
			 * que reciba su señal: el aviso llega por la baliza, y se prueba desde su sección «Beacon»
			 * (probarBaliza), no por aquí. Decir que su señal «no llega» era falso.
			 */
			if (h?.senal.clase === 'baliza')
				return {
					puede: false,
					motivo:
						'Its alert arrives through its beacon: test it from the Beacon section of this page, which opens the test window.'
				};
			return {
				puede: false,
				motivo: 'Its signal cannot reach the console yet, so it cannot be tested.'
			};
		}
		if (!p.prueba)
			return {
				puede: false,
				motivo:
					'Its method includes no test: it will be verified by the first real event that arrives through its signal.'
			};
		if (p.prueba.marca)
			return {
				puede: true,
				forma: 'destino',
				porIp: null,
				ip: null,
				ventanaMin: p.prueba.ventanaMin
			};
		/* Sin marca, cuenta lo que llegue desde el propio destino: hace falta su IP. */
		if (!d.direccion) return sinDireccion(d);
		const ip = normalizarIp(d.direccion);
		if (!ip)
			return {
				puede: false,
				motivo: `To test it, the IP of ${d.nombre} is needed, not its name: enter it under Targets.`,
				destino: d.id
			};
		return { puede: true, forma: 'destino', porIp: 'destino', ip, ventanaMin: p.prueba.ventanaMin };
	}
	if (!h)
		return {
			puede: false,
			motivo: 'Its module is no longer in the catalog, so it cannot be tested.'
		};
	const via = viaDe(h, t.via);
	if (!via || via.ejecutor !== t.ejecutor)
		return {
			puede: false,
			motivo:
				'The method it was deployed with no longer exists in its module, so it cannot be tested.'
		};
	const prueba = via.comprobacion?.prueba;
	if (prueba) {
		const usaDireccion = variablesDeVia(via, h.parametros).usos.some(
			(u) => u.prueba && u.variable.de === 'contexto' && u.variable.nombre === 'destino.direccion'
		);
		if (usaDireccion && !d.direccion) return sinDireccion(d);
		return {
			puede: true,
			forma: 'via',
			porIp: prueba.marca ? null : 'pedir',
			ip: null,
			ventanaMin: prueba.ventanaMin ?? VENTANA_POR_DEFECTO
		};
	}
	if (puertoTcp(via, parametros) === null)
		return {
			puede: false,
			motivo:
				'It includes no test and does not listen on any TCP port: it will be verified by the first real event that arrives.'
		};
	if (!d.direccion || !DIRECCION.test(d.direccion)) return sinDireccion(d);
	return {
		puede: true,
		forma: 'generica',
		porIp: 'pedir',
		ip: null,
		ventanaMin: VENTANA_POR_DEFECTO
	};
}

/* ---------------------------------------------------------------------------
 * Con la base de datos: abrir una prueba y enseñarla
 * ------------------------------------------------------------------------- */

/*
 * Lo que hace falta de una trampa para su prueba: su módulo, sus ajustes y su
 * destino, con la dirección que da hechosDe (la de Destinos o, en la máquina
 * de un sensor, la IP que él cuenta).
 */
async function datosDe(t: Trampa) {
	const h = honeycosas().find((x) => x.id === t.modulo);
	const p = h ? validarParametros(h.parametros, t.parametros) : null;
	const parametros = p?.ok ? p.valor : t.parametros;
	const fila = await destinoDeTrampa(t);
	let direccion: string | null = null;
	if (fila) {
		const sensor = fila.sensor
			? ((await db.select().from(s.sensores).where(eq(s.sensores.id, fila.sensor)))[0] ?? null)
			: null;
		const v = hechosDe(fila, sensor)['destino.direccion']?.valor;
		if (typeof v === 'string') direccion = v;
	}
	/* Publicada en una sola dirección de la máquina: es ahí donde contesta. */
	if (t.escucha) direccion = t.escucha;
	const destino: DestinoDePrueba = {
		id: fila?.id ?? t.sensor,
		nombre: fila?.nombre ?? t.sensor,
		direccion
	};
	return { h, parametros, destino };
}

/*
 * Lo que necesita «Prueba mi detección» (prueba-deteccion.ts) para tocar una
 * trampa desde el nodo: cómo se probaría (comoProbar) y, si es la genérica,
 * su objetivo —su dirección y el primer puerto TCP que publica—, el mismo que
 * enseña «Probar» en su ficha. objetivo es null si no es una trampa genérica
 * con puerto TCP y una dirección conocida (las de vía o destino se prueban con
 * sus pasos, no con un toque). Lee lo de la trampa una sola vez.
 */
export async function toqueDeTrampa(
	t: Trampa,
	estado: EstadoVisible | null
): Promise<{ como: ComoProbar; objetivo: { direccion: string; puerto: number } | null }> {
	const { h, parametros, destino } = await datosDe(t);
	const como = comoProbar(t, estado, h, parametros, destino);
	if (!como.puede || como.forma !== 'generica') return { como, objetivo: null };
	const via = h && viaDe(h, t.via);
	const puerto = via ? puertoTcp(via, parametros) : null;
	if (puerto === null || !destino.direccion || !DIRECCION.test(destino.direccion))
		return { como, objetivo: null };
	return { como, objetivo: { direccion: destino.direccion, puerto } };
}

/* Los pasos de una prueba ya rellenos, para enseñarlos. null si ya no se pueden preparar. */
type PasosDePrueba =
	| {
			forma: 'destino';
			pasos: PasoGenerado[];
			lenguaje: LenguajeManual;
			bloque: string;
			formatos: FormatoPasos[];
	  }
	| { forma: 'via'; pasos: PasoGenerado[]; variables: [string, string][] }
	| {
			forma: 'generica';
			direccion: string;
			puerto: number;
			/* Con protocolo, la conexión sola no basta: hace falta su petición. */
			protocolo?: Protocolo;
			windows: string;
			linux: string;
	  };

type Protocolo = NonNullable<CargaContenedor['contenedor']['toque']>['protocolo'];

/*
 * Lo que tiene que hacer una persona para tocar la trampa genérica, lo mismo que
 * hace su sensor (sensor/internal/toque): sin contenedor.toque, conectar y colgar;
 * con él, la petición de su protocolo (sin credenciales ni nada que sea ataque).
 * En Windows, curl.exe y nslookup vienen con el sistema. Pura.
 */
export function ordenesDeToque(
	toque: CargaContenedor['contenedor']['toque'],
	direccion: string,
	puerto: number
): { windows: string; linux: string } {
	const hostPuerto = `${direccion.includes(':') ? `[${direccion}]` : direccion}:${puerto}`;
	const ruta = toque?.ruta ?? '/';
	switch (toque?.protocolo) {
		case 'http':
			return {
				windows: `curl.exe -s -o NUL "http://${hostPuerto}${ruta}"`,
				linux: `curl -s -o /dev/null 'http://${hostPuerto}${ruta}'`
			};
		case 'https':
		case 'tls':
			/* Su certificado es propio, de nadie: -k. Un GET también hace el saludo TLS. */
			return {
				windows: `curl.exe -sk -o NUL "https://${hostPuerto}${ruta}"`,
				linux: `curl -sk -o /dev/null 'https://${hostPuerto}${ruta}'`
			};
		case 'dns': {
			const nslookup = `nslookup -vc -port=${puerto} sugardaddy-healthcheck.invalid ${direccion}`;
			return { windows: nslookup, linux: nslookup };
		}
	}
	return {
		windows: `Test-NetConnection -ComputerName ${direccion} -Port ${puerto}`,
		linux: `nc -vz ${direccion} ${puerto}`
	};
}

function pasosDePrueba(
	t: Trampa,
	h: Honeycosa | undefined,
	parametros: Record<string, unknown>,
	d: DestinoDePrueba,
	forma: FormaPrueba,
	nonce: string
): { pasos: PasosDePrueba; marca: Marca | null } | { error: string } {
	if (forma === 'destino') {
		const p = t.manual;
		if (!p?.prueba) return { error: 'Its method includes no test.' };
		const r = probar(p, nonce);
		return {
			pasos: {
				forma,
				pasos: r.pasos,
				lenguaje: p.lenguaje,
				bloque: bloqueDeVariables({ lenguaje: p.lenguaje, variables: { ...p.variables, nonce } }),
				formatos: formatosDe(p)
			},
			marca: r.marca ?? null
		};
	}
	const via = h && viaDe(h, t.via);
	if (!h || !via)
		return { error: 'The method it was deployed with no longer exists in its module.' };
	if (forma === 'via') {
		const r = pruebaDeVia(
			h,
			via.id,
			parametros,
			{
				trampa: { id: t.id, nombre: t.nombre },
				destino: { id: d.id, nombre: d.nombre, ...(d.direccion ? { direccion: d.direccion } : {}) },
				trampas: {}
			},
			nonce
		);
		if (!r) return { error: 'Its method includes no test.' };
		if (!r.ok) return { error: r.errores.join('; ') };
		return {
			pasos: { forma, pasos: r.valor.pasos, variables: conOrdenes(r.valor) },
			marca: r.valor.marca ?? null
		};
	}
	const puerto = puertoTcp(via, parametros);
	if (puerto === null || !d.direccion || !DIRECCION.test(d.direccion))
		return { error: 'It no longer has a TCP port, or its target no longer has an address.' };
	const toque = (via.carga as Partial<CargaContenedor>).contenedor?.toque;
	return {
		pasos: {
			forma,
			direccion: d.direccion,
			puerto,
			...(toque ? { protocolo: toque.protocolo } : {}),
			...ordenesDeToque(toque, d.direccion, puerto)
		},
		marca: null
	};
}

/* Con órdenes en sus pasos (sin lenguaje, en una contenedor@1), los valores que usan, para enseñarlos. */
const conOrdenes = (p: PruebaDeVia): [string, string][] =>
	p.pasos.some((x) => x.orden !== undefined || x.comprobar !== undefined)
		? Object.entries(p.variables)
		: [];

/* Abierta, con su id; o por qué no. */
export type AbrirPrueba = { abierta: string; nonce: string } | 'no-existe' | { error: string };

/*
 * «Probar» (§8.3): abre una prueba de la trampa con un nonce nuevo y su
 * ventana, con la marca ya rellena o las IPs de las que tiene que venir el
 * evento. ip: la que dice quien prueba, si la prueba no tiene marca (por
 * defecto, la de su navegador), o varias: las que puede llevar el toque de
 * «Prueba mi detección», que sale del nodo por el NAT de Docker. Queda en la
 * auditoría: es una persona quien decide que unos eventos no pasen al motor
 * de respuesta.
 *
 * opciones: la ventana, si no es la de su forma (el toque llega en segundos:
 * no hace falta dejar abiertos 15 minutos en los que lo que llegue de esas IPs
 * no avisaría), y los estados visibles ya leídos, para no volver a leerlos por
 * cada trampa al probar muchas a la vez.
 */
export async function abrirPrueba(
	quien: string,
	id: string,
	ip: string | readonly string[] | null,
	opciones: {
		ventanaMin?: number;
		estados?: Map<string, EstadoVisible>;
		/* La toca el sensor, que marca su evento con el nonce: no hacen falta IPs. */
		porToque?: boolean;
		/* false: sin su línea de auditoría (el canario apunta una por vuelta, no una por trampa). */
		auditar?: boolean;
	} = {}
): Promise<AbrirPrueba> {
	const [t] = await db.select().from(s.trampas).where(eq(s.trampas.id, id));
	if (!t) return 'no-existe';
	const { h, parametros, destino } = await datosDe(t);
	const estado = (opciones.estados ?? (await estadosVisibles())).get(t.id) ?? null;
	const como = comoProbar(t, estado, h, parametros, destino);
	if (!como.puede) return { error: como.motivo };
	let esperadas = como.ip ? [como.ip] : [];
	if (como.porIp === 'pedir' && !opciones.porToque) {
		const dichas = typeof ip === 'string' ? [ip] : (ip ?? []);
		esperadas = [...new Set(dichas.map(normalizarIp).filter((x) => x !== null))];
		if (!esperadas.length)
			return {
				error:
					'Enter the IP of the machine you will test from (for example, 10.0.0.25): that is how the console will know which event belongs to the test.'
			};
	}
	const nonce = nuevoNonce();
	const r = pasosDePrueba(t, h, parametros, destino, como.forma, nonce);
	if ('error' in r) return { error: `Cannot prepare its test: ${r.error}` };
	const ventanaMin = opciones.ventanaMin ?? como.ventanaMin;
	const marca = opciones.porToque ? marcaDeToque(nonce) : r.marca;
	const abierta = await db.transaction(async (tx) => {
		const [p] = await tx
			.insert(s.pruebas)
			.values({
				trampa: t.id,
				nonce,
				ip: marca ? null : (esperadas[0] ?? null),
				ips: marca ? null : esperadas,
				marca,
				hasta: sql`now() + ${ventanaMin} * interval '1 minute'`,
				quien
			})
			.returning({ id: s.pruebas.id, hasta: s.pruebas.hasta });
		if (opciones.auditar !== false)
			await tx.insert(s.auditoria).values({
				quien,
				accion: 'test opened',
				detalle: {
					id: t.id,
					prueba: p.id,
					hasta: p.hasta.toISOString(),
					...(marca ? { marca } : { ips: esperadas })
				}
			});
		return p.id;
	});
	return { abierta, nonce };
}

/* Las IPs de una prueba; la de «ip» si la abrió una consola anterior a «ips». */
const ipsDe = (p: { ip: string | null; ips: string[] | null }): string[] =>
	p.ips ?? (p.ip ? [p.ip] : []);

export type PruebaVista = {
	id: string;
	/* esperando: dentro de la ventana (más el margen) y sin evento; recibida: ya llegó uno. */
	estado: 'esperando' | 'recibida' | 'caducada';
	desde: string;
	hasta: string;
	/* Sin marca: las IPs de las que tiene que venir. */
	ips: string[];
	conMarca: boolean;
	evento: { recibido: string; ip: string | null } | null;
	pasos: PasosDePrueba | null;
};

/*
 * Lo que enseña la ficha de una trampa sobre «Probar»: si se puede y cómo, y
 * la última prueba con sus pasos rellenos (con su nonce) y si ya llegó su
 * evento.
 */
export async function pruebaDeTrampa(
	t: Trampa,
	estado: EstadoVisible | null,
	ahora = Date.now()
): Promise<{ como: ComoProbar; ultima: PruebaVista | null }> {
	const { h, parametros, destino } = await datosDe(t);
	const como = comoProbar(t, estado, h, parametros, destino);
	const [p] = await db
		.select()
		.from(s.pruebas)
		/* La del canario no: la ficha enseña la última que hizo una persona. */
		.where(and(eq(s.pruebas.trampa, t.id), ne(s.pruebas.quien, QUIEN_CANARIO)))
		.orderBy(desc(s.pruebas.desde))
		.limit(1);
	if (!p) return { como, ultima: null };
	const [e] = p.evento
		? await db
				.select({ recibido: s.eventos.recibido, ip: s.eventos.ip })
				.from(s.eventos)
				.where(eq(s.eventos.id, p.evento))
		: [];
	const forma: FormaPrueba =
		EJECUTORES[t.ejecutor]?.corre === 'consola'
			? 'destino'
			: h && viaDe(h, t.via)?.comprobacion?.prueba
				? 'via'
				: 'generica';
	const r = pasosDePrueba(t, h, parametros, destino, forma, p.nonce);
	return {
		como,
		ultima: {
			id: p.id,
			estado: p.evento
				? 'recibida'
				: ahora <= p.hasta.getTime() + MARGEN_MS
					? 'esperando'
					: 'caducada',
			desde: p.desde.toISOString(),
			hasta: p.hasta.toISOString(),
			ips: ipsDe(p),
			conMarca: p.marca !== null,
			evento: e ? { recibido: e.recibido.toISOString(), ip: e.ip } : null,
			pasos: 'error' in r ? null : r.pasos
		}
	};
}

/* El nonce de la prueba abierta de una trampa, para descargar su script; null si no hay. */
export async function nonceAbierto(id: string): Promise<string | null> {
	/* El guion de ?parte=probar solo sale con la ventana VIVA: si la prueba
	 * ya disparó (nonce_usado marcado en su baliza), el código está gastado y
	 * ejecutarlo sería señal real, no prueba. Las trampas sin baliza no
	 * tienen ventana que gastar y quedan como estaban. */
	const [p] = await db
		.select({ nonce: s.pruebas.nonce })
		.from(s.pruebas)
		.leftJoin(s.balizas, and(eq(s.balizas.trampa, s.pruebas.trampa), isNull(s.balizas.rotacion)))
		.where(
			and(
				eq(s.pruebas.trampa, id),
				sql`${s.pruebas.hasta} >= now() - ${MARGEN_MS / 1000} * interval '1 second'`,
				isNull(s.balizas.nonceUsado)
			)
		)
		.orderBy(desc(s.pruebas.desde))
		.limit(1);
	return p?.nonce ?? null;
}

/* ---------------------------------------------------------------------------
 * En la entrega de eventos
 * ------------------------------------------------------------------------- */

/* Una prueba abierta, con lo que hace falta para saber si un evento es suyo. */
export type PruebaAbierta = {
	id: string;
	trampa: string;
	/* De qué trampa son los eventos que cuentan: la propia o, si su señal es otra, esa (o ninguna). */
	de: string | null;
	/* Si su señal es otra trampa, la marca con que se reconoce lo sembrado: el evento tiene que activarla. */
	senal: Marca | null;
	marca: Marca | null;
	/* Sin marca: las IPs de las que tiene que venir su evento. */
	ips: string[];
	desde: Date;
	hasta: Date;
	evento: string | null;
	/* Quién la abrió: una persona o el canario (canario.ts). */
	quien: string;
};

/*
 * Las pruebas que siguen abiertas (con el margen) de las trampas de un
 * sensor: las suyas y las manuales cuya señal recibe. Una consulta por
 * entrega, por el índice de las trampas del sensor.
 */
export async function pruebasAbiertas(tx: Bd, sensor: string): Promise<PruebaAbierta[]> {
	const filas = await tx
		.select({
			id: s.pruebas.id,
			trampa: s.pruebas.trampa,
			marca: s.pruebas.marca,
			ip: s.pruebas.ip,
			ips: s.pruebas.ips,
			desde: s.pruebas.desde,
			hasta: s.pruebas.hasta,
			evento: s.pruebas.evento,
			quien: s.pruebas.quien,
			senalTrampa: s.trampas.senalTrampa,
			senal: sql<Marca | null>`${s.trampas.manual} -> 'marca'`
		})
		.from(s.pruebas)
		.innerJoin(s.trampas, eq(s.trampas.id, s.pruebas.trampa))
		.where(
			and(
				eq(s.trampas.sensor, sensor),
				sql`${s.pruebas.hasta} >= now() - ${MARGEN_MS / 1000} * interval '1 second'`
			)
		);
	return filas.map(({ senalTrampa, senal, ip, ips, ...p }) => {
		const porOtra = senalTrampa !== null || (senal !== null && typeof senal === 'object');
		return {
			...p,
			ips: ipsDe({ ip, ips }),
			de: porOtra ? senalTrampa : p.trampa,
			senal: porOtra && senal && typeof senal === 'object' ? senal : null
		};
	});
}

/*
 * Las trampas de ese sensor en las que nada se descarta, aunque salga de su propia
 * máquina (ignorarPropio en el plan): las que tienen una prueba abierta, porque probar
 * desde el propio sensor es lo normal, y las que reciben la señal de un cebo. Un cebo
 * puesto en la máquina del sensor solo puede avisar desde ella: es lo que está vigilando.
 */
export async function trampasQueRegistranSiempre(sensor: string): Promise<string[]> {
	const [abiertas, sembradas, balizas] = await Promise.all([
		pruebasAbiertas(db, sensor),
		db
			.selectDistinct({ de: s.trampas.senalTrampa })
			.from(s.trampas)
			.where(
				inArray(
					s.trampas.senalTrampa,
					db.select({ id: s.trampas.id }).from(s.trampas).where(eq(s.trampas.sensor, sensor))
				)
			),
		db
			.selectDistinct({ de: s.balizas.receptor })
			.from(s.balizas)
			.where(and(eq(s.balizas.sensor, sensor), isNotNull(s.balizas.receptor)))
	]);
	return [...new Set([...abiertas, ...sembradas, ...balizas].flatMap((x) => (x.de ? [x.de] : [])))];
}

/*
 * Si un evento de la trampa objetivo activa la señal de un cebo, para su prueba. Si la
 * marca de la prueba mira el MISMO campo que la señal, manda la de la prueba: el guion
 * pone allí su valor con el nonce en lugar del sembrado (la clave Bearer de
 * configuracion-mcp, la cookie de cookie-sesion, el nombre de nombre-dns) y las dos a la
 * vez no se pueden cumplir. En campos distintos hacen falta las dos (el usuario sembrado
 * y la contraseña de la prueba, en credencial-ssh).
 */
function activaSenal(e: Evento, senal: Marca, marca: Marca | null): boolean {
	return (marca !== null && marca.campo === senal.campo) || cumpleMarca(e, senal);
}

/*
 * Las pruebas de las que es un evento recibido a esa hora (§8.3): de su
 * trampa (o de la que recibe su señal, si la activa), dentro de la ventana
 * más el margen, y con la marca de la prueba o, si no tiene, desde una de sus
 * IPs. Pura.
 */
export function pruebasDe(e: Evento, recibido: Date, abiertas: PruebaAbierta[]): PruebaAbierta[] {
	const cuando = recibido.getTime();
	const ip = normalizarIp(e.origen?.ip);
	return abiertas.filter(
		(p) =>
			p.de === e.trampa.id &&
			(p.de === p.trampa || (p.senal !== null && activaSenal(e, p.senal, p.marca))) &&
			cuando >= p.desde.getTime() &&
			cuando <= p.hasta.getTime() + MARGEN_MS &&
			(p.marca ? cumpleMarca(e, p.marca) : ip !== null && p.ips.some((x) => normalizarIp(x) === ip))
	);
}

/*
 * Lo que rodea a una prueba con marca. La marca solo la trae un evento (el inicio de sesión
 * con la contraseña de la prueba); los demás de esa misma prueba (la comprobación de que se
 * llega, conectar, negociar, cerrar) no la llevan, y el sensor no siempre da un identificador
 * de sesión. Sin esto, con una trampa «interno», pulsar «Probar» abría un incidente (visto
 * en vivo con disparador-mssql-cebo, 2026-11-24). Son de la prueba los eventos de la misma
 * trampa y la misma IP a menos de CERCA_DE_LA_PRUEBA_MS (por el «cuando» del sensor, el mismo
 * reloj para los dos) de un evento con la marca.
 */
export const CERCA_DE_LA_PRUEBA_MS = 60_000;
export type Marcado = { trampa: string; ip: string; cuando: number };

/* Los eventos de la entrega que cumplen la marca de una prueba abierta. Pura. */
export function marcadosDePrueba(
	eventos: Evento[],
	recibido: Date,
	abiertas: PruebaAbierta[]
): Marcado[] {
	if (!abiertas.some((p) => p.marca)) return [];
	return eventos.flatMap((e) => {
		const ip = normalizarIp(e.origen?.ip);
		const cuando = Date.parse(e.cuando);
		return ip && !Number.isNaN(cuando) && pruebasDe(e, recibido, abiertas).some((p) => p.marca)
			? [{ trampa: e.trampa.id, ip, cuando }]
			: [];
	});
}

/*
 * ¿Está cerca de un evento con marca: misma trampa, misma IP, a menos de un minuto? Nunca
 * otro inicio de sesión: ese se juzga por su credencial. Pura.
 */
export function cercaDeUnaPrueba(
	e: Pick<Evento, 'trampa' | 'origen' | 'cuando' | 'accion'>,
	marcados: Marcado[]
): boolean {
	/* Un inicio de sesión lleva su propia credencial: es de la prueba solo si cumple la marca. */
	if (e.accion === 'autenticacion') return false;
	const ip = normalizarIp(e.origen?.ip);
	const cuando = Date.parse(e.cuando);
	if (!ip || Number.isNaN(cuando)) return false;
	return marcados.some(
		(m) =>
			m.trampa === e.trampa.id &&
			m.ip === ip &&
			Math.abs(m.cuando - cuando) <= CERCA_DE_LA_PRUEBA_MS
	);
}

/*
 * Lo que llega ANTES que el evento con la marca (la comprobación de que se llega, la
 * conexión) no puede reconocerse al llegar: aún no hay marca a la que estar cerca. Visto en
 * vivo en KEBAPS (0.33.6, 2026-11-27): Test-NetConnection llegó en una entrega y el inicio
 * de sesión con la marca en la siguiente, y la conexión abrió un incidente «interno». Así
 * que, con una prueba con marca abierta en su trampa, un evento sin marca (que no sea un
 * inicio de sesión: ese va por su credencial) espera ESPERA_DE_LA_MARCA_MS antes de pasar a
 * incidentes, avisos y motor. Si en ese tiempo llega la marca, marcarVecinos lo ha dejado
 * como prueba y ya no pasa; si no, pasa igual que cualquier otro, solo más tarde. Pura.
 */
export const ESPERA_DE_LA_MARCA_MS = CERCA_DE_LA_PRUEBA_MS + 15_000;
export function aEsperaDeLaMarca(
	e: Pick<Evento, 'trampa' | 'origen' | 'accion'>,
	abiertas: PruebaAbierta[]
): boolean {
	if (e.accion === 'autenticacion' || !normalizarIp(e.origen?.ip)) return false;
	return abiertas.some((p) => p.marca && p.de === e.trampa.id);
}

/*
 * Al llegar un evento con la marca, los ya guardados sin marcar de su misma trampa e IP a
 * menos de CERCA_DE_LA_PRUEBA_MS pasan a ser de la prueba (salvo un inicio de sesión). Da
 * los ids que ha cambiado.
 */
export async function marcarVecinos(tx: Bd, marcados: Marcado[]): Promise<string[]> {
	const ids: string[] = [];
	for (const m of marcados) {
		const filas = await tx
			.update(s.eventos)
			.set({ prueba: true })
			.where(
				and(
					eq(s.eventos.trampa, m.trampa),
					eq(s.eventos.ip, m.ip),
					eq(s.eventos.prueba, false),
					ne(s.eventos.accion, 'autenticacion'),
					sql`${s.eventos.cuando} between ${new Date(m.cuando - CERCA_DE_LA_PRUEBA_MS).toISOString()}::timestamptz and ${new Date(m.cuando + CERCA_DE_LA_PRUEBA_MS).toISOString()}::timestamptz`
				)
			)
			.returning({ id: s.eventos.id });
		ids.push(...filas.map((f) => f.id));
	}
	return ids;
}

/*
 * Los eventos ya guardados como prueba en la ventana de las pruebas con marca que siguen
 * abiertas: lo que llega en una entrega posterior (el cierre) también es de la prueba. Solo
 * si hay alguna; con tope.
 */
export async function marcadosGuardados(tx: Bd, abiertas: PruebaAbierta[]): Promise<Marcado[]> {
	const conMarca = abiertas.filter((p) => p.marca && p.de);
	if (!conMarca.length) return [];
	const desde = new Date(Math.min(...conMarca.map((p) => p.desde.getTime())));
	const filas = await tx
		.select({ trampa: s.eventos.trampa, ip: s.eventos.ip, cuando: s.eventos.cuando })
		.from(s.eventos)
		.where(
			and(
				eq(s.eventos.prueba, true),
				isNotNull(s.eventos.ip),
				inArray(s.eventos.trampa, [...new Set(conMarca.map((p) => p.de!))]),
				sql`${s.eventos.recibido} >= ${desde.toISOString()}::timestamptz`
			)
		)
		.limit(500);
	return filas.flatMap((f) => {
		const ip = normalizarIp(f.ip);
		return ip ? [{ trampa: f.trampa, ip, cuando: f.cuando.getTime() }] : [];
	});
}

/*
 * Un evento de prueba ya guardado (con prueba = true): es el de cada prueba
 * que aún no tenía, y comprueba la trampa probada si no es la suya (la que
 * recibe la señal de otra). colocacion: lo leído de cada trampa al empezar la
 * entrega, que se actualiza aquí.
 */
export async function anotarPrueba(
	tx: Tx,
	evento: string,
	pruebas: PruebaAbierta[],
	recibido: Date,
	colocacion: Map<string, FilaColocacion>,
	propia: string
) {
	for (const p of pruebas) {
		if (p.evento === null) {
			await tx
				.update(s.pruebas)
				.set({ evento })
				.where(and(eq(s.pruebas.id, p.id), sql`${s.pruebas.evento} IS NULL`));
			p.evento = evento;
		}
		const f = colocacion.get(p.trampa);
		if (p.trampa !== propia && f && !f.comprobada) {
			const cambio = await comprobarConEvento(tx, p.trampa, f, recibido);
			colocacion.set(p.trampa, { ...f, ...cambio });
		}
	}
}

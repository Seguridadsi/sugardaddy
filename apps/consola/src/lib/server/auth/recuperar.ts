// SPDX-License-Identifier: AGPL-3.0-only
/*
 * «¿Has olvidado la contraseña?» del login local: un código de 6 cifras al
 * correo de recuperación del usuario. El nodo genera el código y guarda solo su
 * hash; lo entrega por correo el panel de SeguridadSI, porque un nodo no tiene
 * cómo mandar correo: por el canal firmado si a este nodo lo gestiona un panel,
 * y por la puerta abierta de community si no.
 *
 * SeguridadSI también puede mandar un código desde su panel al correo de
 * contacto de un cliente de pago (canal.ts lo recibe, solo su hash, en el estado
 * firmado): se canjea aquí igual, con origen «panel».
 *
 * Reglas que no se tocan:
 *  - Nunca se dice si el usuario existe o tiene correo: la respuesta es la misma
 *    y el envío va aparte, para que tampoco lo delate el reloj.
 *  - El código caduca a los 15 minutos y aguanta 5 intentos; pedir otro anula el
 *    anterior. Como mucho uno por minuto y 5 por hora para cada usuario.
 *  - Canjearlo cambia la contraseña y desbloquea la cuenta; queda en la auditoría.
 */
import { randomInt, randomUUID } from 'node:crypto';
import { and, eq, gt, isNull, lt, sql } from 'drizzle-orm';
import { codigoRecuperacionCorrecto, hashCodigoRecuperacion } from '@sugardaddy/canal';
import { db, schema as s } from '../db';
import { auditar } from '../consultas';
import { mandarCodigoPorCanal, urlPanelValida } from '../canal';
import { centralDelNodo } from '../central-url';
import { Freno, claveIp } from './freno';
import { hashClave } from '@sugardaddy/entra/clave';
import {
	cambiarClave,
	correoValido,
	identidadDe,
	loginLocalHabilitado,
	MIN_CLAVE,
	revocarTokensApiDe
} from './local';
import type { Identidad } from './entra';
import { queToca } from './segundo-factor';
import { retoDelPanel } from '../reto-panel';

export const MINUTOS_CODIGO = 15;
const INTENTOS = 5;
const POR_HORA = 5;
/*
 * Tope de códigos por usuario y día: con 5 intentos por código, como mucho
 * 50 intentos al día sobre un millón de códigos, y cada uno llega por correo a
 * su dueño.
 */
const POR_DIA = 10;
const ENTRE_PETICIONES_MS = 60_000;

/*
 * Frenos por IP, aparte de los de cada usuario y cada código: quien prueba
 * códigos o pide muchos desde una misma dirección se para ahí, sea cual sea el
 * usuario. No hay uno global: con unas pocas IP cualquiera lo gastaría y nadie
 * podría recuperar su cuenta. Lo que se adivina desde muchas IP ya lo acotan los
 * cinco intentos de cada código y los diez códigos al día de cada usuario.
 */
const PEDIR_POR_IP = new Freno(10, 3600_000);
const CANJE_POR_IP = new Freno(10, 15 * 60_000);
export const DEMASIADOS = 'Too many attempts. Wait a few minutes and try again.';

/* Para las pruebas. */
export function _olvidarFrenos() {
	PEDIR_POR_IP.olvidar();
	CANJE_POR_IP.olvidar();
}

const PANEL = centralDelNodo();

const rc = s.recuperacionesClave;
const norma = (u: string) => u.trim().toLowerCase().slice(0, 64);

/*
 * A quién se refiere lo escrito en «usuario». Vale también su correo: el mensaje con
 * el código no dice el usuario, y quien lo recibe escribe lo que tiene delante. Solo
 * si ese correo es de una cuenta y nada más; con dos, no se elige por nadie.
 */
async function deQuien(escrito: string) {
	const campos = {
		id: s.usuariosLocales.id,
		usuario: s.usuariosLocales.usuario,
		correo: s.usuariosLocales.correo
	};
	const nombre = norma(escrito);
	if (!nombre) return undefined;
	const [u] = await db
		.select(campos)
		.from(s.usuariosLocales)
		.where(eq(s.usuariosLocales.usuario, nombre));
	if (u || !escrito.includes('@')) return u;
	const porCorreo = await db
		.select(campos)
		.from(s.usuariosLocales)
		.where(sql`lower(${s.usuariosLocales.correo}) = ${escrito.trim().toLowerCase().slice(0, 254)}`)
		.limit(2);
	return porCorreo.length === 1 ? porCorreo[0] : undefined;
}

export const hashCodigo = hashCodigoRecuperacion;
export const codigoCorrecto = codigoRecuperacionCorrecto;

/* Lleva el código al panel para que lo mande. true si el panel dice que lo ha mandado. */
async function mandar(correo: string, codigo: string): Promise<boolean> {
	const porCanal = await mandarCodigoPorCanal(correo, codigo);
	if (porCanal !== null) return porCanal;
	if (!urlPanelValida(PANEL)) return false;
	try {
		/* La prueba de trabajo del panel antes de mandar el correo (reto-panel.ts). */
		const reto = await retoDelPanel(PANEL, 'recuperacion');
		const r = await fetch(`${PANEL}/api/recuperacion`, {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ correo, codigo, ...reto }),
			signal: AbortSignal.timeout(15_000)
		});
		return r.status === 202;
	} catch {
		return false;
	}
}

async function enviarYApuntar(usuario: string, correo: string, codigo: string) {
	const enviado = await mandar(correo, codigo);
	await auditar('anonymous', 'recovery code requested', {
		usuario,
		resultado: enviado ? 'sent' : 'could not be sent'
	});
}

/*
 * Pide un código para `usuario`. No devuelve nada a propósito: quien llama
 * contesta siempre lo mismo. El envío no se espera (ver la cabecera).
 */
export async function pedirCodigo(usuario: string, ip?: string | null): Promise<void> {
	if (!loginLocalHabilitado()) return;
	const nombre = norma(usuario);
	if (ip !== undefined && !PEDIR_POR_IP.pasa(claveIp(ip))) {
		await auditar('anonymous', 'recovery code requested', {
			usuario: nombre,
			resultado: 'throttled by address'
		});
		return;
	}
	const u = await deQuien(usuario);
	if (!u || !correoValido(u.correo)) {
		await auditar('anonymous', 'recovery code requested', {
			usuario: nombre,
			resultado: u ? 'no email' : 'does not exist'
		});
		return;
	}

	const ahora = Date.now();
	const recientes = await db
		.select({ creada: rc.creada })
		.from(rc)
		.where(
			and(
				eq(rc.usuarioId, u.id),
				eq(rc.origen, 'correo'),
				gt(rc.creada, new Date(ahora - 86_400_000))
			)
		);
	const enLaHora = recientes.filter((r) => ahora - r.creada.getTime() < 3600_000);
	if (
		recientes.length >= POR_DIA ||
		enLaHora.length >= POR_HORA ||
		recientes.some((r) => ahora - r.creada.getTime() < ENTRE_PETICIONES_MS)
	) {
		await auditar('anonymous', 'recovery code requested', {
			usuario: nombre,
			resultado: 'throttled'
		});
		return;
	}

	const codigo = String(randomInt(0, 1_000_000)).padStart(6, '0');
	await db.transaction(async (tx) => {
		/* Pedir otro anula el que hubiera abierto. */
		await tx
			.update(rc)
			.set({ cerrada: new Date(ahora) })
			.where(and(eq(rc.usuarioId, u.id), eq(rc.origen, 'correo'), isNull(rc.cerrada)));
		await tx.insert(rc).values({
			id: randomUUID(),
			usuarioId: u.id,
			codigoHash: hashCodigo(codigo),
			origen: 'correo',
			caduca: new Date(ahora + MINUTOS_CODIGO * 60_000)
		});
	});
	void enviarYApuntar(u.usuario, u.correo, codigo).catch(() => {});
}

/*
 * `pendiente`: la cuenta tiene segundo factor y la contraseña nueva aún NO se ha
 * escrito; va en el paso de entrada y se aplica al superar el factor (C41).
 */
export type ClavePendiente = { claveHash: string; usuario: string; origen: string | null };
export type Canje =
	| { ok: true; id: string; identidad: Identidad; pendiente?: ClavePendiente }
	| { ok: false; error: string };

/* El mismo texto exista el usuario o no: lo que falla puede ser cualquiera de las tres cosas. */
export const NO_VALE =
	'That username and code do not match, or the code has expired. Use the code from the most recent email, or request another.';
/* Lo que se ve sin mirar la base: no delata nada y no gasta un intento. */
export const CODIGO_INCOMPLETO =
	'The code has 6 digits. Check that you entered all of them and try again.';
const SIN_FACTOR =
	'This account has no second factor yet, so a code alone cannot reset its password. Ask an administrator to reset it.';

/* Canjea el código: si vale, pone la contraseña nueva y cierra todos los códigos abiertos del usuario. */
export async function canjearCodigo(
	usuario: string,
	codigo: string,
	nueva: string,
	ip?: string | null
): Promise<Canje> {
	if (!loginLocalHabilitado()) return { ok: false, error: NO_VALE };
	if (ip !== undefined && !CANJE_POR_IP.pasa(claveIp(ip))) {
		await auditar('anonymous', 'recovery code failed', {
			usuario: norma(usuario),
			resultado: 'throttled by address'
		});
		return { ok: false, error: DEMASIADOS };
	}
	if (nueva.length < MIN_CLAVE)
		return { ok: false, error: `The password needs at least ${MIN_CLAVE} characters.` };
	/* Se pega con espacios, guiones o el salto de línea del correo: cuentan solo las cifras. */
	const limpio = codigo.replace(/\D+/g, '');
	const escrito = norma(usuario);
	/*
	 * Todo rechazo queda en la auditoría con su motivo. Estos dos salían sin dejar
	 * rastro y con el mensaje de «caducado», y no había forma de saber qué pasó.
	 */
	if (limpio.length !== 6) {
		await auditar('anonymous', 'recovery code failed', {
			usuario: escrito,
			resultado: 'incomplete code'
		});
		return { ok: false, error: CODIGO_INCOMPLETO };
	}
	const u = await deQuien(usuario);
	if (!u) {
		await auditar('anonymous', 'recovery code failed', {
			usuario: escrito,
			resultado: 'does not exist'
		});
		return { ok: false, error: NO_VALE };
	}
	const nombre = u.usuario;

	/*
	 * El intento se gasta ANTES de comparar, en la misma sentencia que mira si
	 * quedan: con peticiones a la vez, Postgres vuelve a evaluar el «intentos < 5»
	 * de cada una tras la anterior, así que entre todas no pasan de 5 por código.
	 * Leer primero y sumar después dejaba comparar sin límite en paralelo.
	 */
	const abiertas = await db
		.update(rc)
		.set({ intentos: sql`${rc.intentos} + 1` })
		.where(
			and(
				eq(rc.usuarioId, u.id),
				isNull(rc.cerrada),
				gt(rc.caduca, new Date()),
				lt(rc.intentos, INTENTOS)
			)
		)
		.returning({ id: rc.id, codigoHash: rc.codigoHash, origen: rc.origen });
	const buena = abiertas.find((r) => codigoCorrecto(limpio, r.codigoHash));
	if (!buena) {
		await auditar('anonymous', 'recovery code failed', {
			usuario: nombre,
			resultado: abiertas.length ? 'wrong code' : 'no open code'
		});
		return { ok: false, error: NO_VALE };
	}

	/* Se gasta de forma atómica: con dos peticiones a la vez, solo una lo cierra. */
	const [gastada] = await db
		.update(rc)
		.set({ cerrada: new Date() })
		.where(and(eq(rc.id, buena.id), isNull(rc.cerrada)))
		.returning({ id: rc.id });
	if (!gastada) return { ok: false, error: NO_VALE };
	await db
		.update(rc)
		.set({ cerrada: new Date() })
		.where(and(eq(rc.usuarioId, u.id), isNull(rc.cerrada)));

	/*
	 * Con el segundo factor exigido y la cuenta aún sin ninguno, el código del correo
	 * sería el único factor: cambiaría la contraseña y el siguiente paso dejaría dar de
	 * alta un factor nuevo, el de quien tenga el buzón (auditoría 2026-11-26, ZC-4).
	 * Esa cuenta la restablece un administrador. El código ya está gastado.
	 */
	const toca = await queToca(u.id);
	if (toca === 'alta') {
		await auditar('anonymous', 'recovery code refused', {
			usuario: nombre,
			motivo: 'the account has no second factor yet'
		});
		return { ok: false, error: SIN_FACTOR };
	}

	/*
	 * Con segundo factor, nada se escribe todavía: ni la contraseña, ni cerrar sus
	 * sesiones, ni revocar sus tokens. Quien tiene el buzón pero no el móvil no
	 * deja al dueño fuera (auditoría C41). Se aplica en segundo-factor.ts al
	 * superar el factor (aplicarRecuperacion), con su auditoría.
	 */
	if (toca === 'verificar') {
		const [fila] = await db.select().from(s.usuariosLocales).where(eq(s.usuariosLocales.id, u.id));
		if (!fila) return { ok: false, error: NO_VALE };
		return {
			ok: true,
			id: u.id,
			identidad: identidadDe(fila),
			pendiente: { claveHash: hashClave(nueva), usuario: nombre, origen: buena.origen }
		};
	}

	/* cambiarClave ya cierra todas sus sesiones. */
	const r = await cambiarClave(u.id, nueva);
	if (!r.ok) return r;
	await auditar(r.identidad.correo, 'password reset with code', {
		usuario: nombre,
		origen: buena.origen
	});
	/*
	 * Recuperar con código es el caso de restablecer(): la cuenta quizá estaba en
	 * otras manos, así que también fuera sus tokens de API (auditoría 2026-11-14, §5).
	 */
	await revocarTokensApiDe(r.identidad.correo, u.id, 'password reset with code');
	return { ok: true, id: u.id, identidad: r.identidad };
}

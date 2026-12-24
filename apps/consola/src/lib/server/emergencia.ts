// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Entrada de emergencia con llave FIDO2/WebAuthn, para cuando Entra no
 * responde, no hay internet o el nodo aún no lo tiene configurado.
 *
 * Una llave se registra de dos maneras: un administrador con su sesión
 * normal, o con un código de un solo uso que solo puede sacar quien tiene
 * acceso a la máquina (scripts/emergencia.mjs). Entrar con ella da rol de
 * administrador y queda marcado en la auditoría y en la barra.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { almacenDeRetos } from './retos';
import {
	generateAuthenticationOptions,
	generateRegistrationOptions,
	verifyAuthenticationResponse,
	verifyRegistrationResponse,
	type AuthenticationResponseJSON,
	type RegistrationResponseJSON
} from '@simplewebauthn/server';
import { and, eq, isNull, ne, sql } from 'drizzle-orm';
import { db, schema as s } from './db';
import { auditar } from './consultas';
import { redDe } from './auth/freno';

const VIDA_RETO = 5 * 60_000;
/*
 * La cookie con el id del reto en curso. `__Host-` (Secure, Path=/, sin Domain): el id
 * no va atado a la sesión, así que no se deja que otro nombre de la misma zona (otro
 * `*.nodos.seguridadsi.com`) la fije con Domain.
 */
export const COOKIE_RETO = '__Host-sd_reto';
/* `alta`: el hash del código de alta con el que se pidió el reto, si fue así. Se gasta al registrar. */
type RetoAlta = { reto: string; nombre: string; quien: string; alta?: string };
/*
 * Pedir un reto de entrada no exige sesión: el almacén tiene tope (retos.ts). Los
 * de alta van en otro (auditoría 2026-11-14, h01): quien pide retos de entrada en
 * bucle no echa el de un administrador que está registrando una llave, y un reto
 * de un tipo no sirve para el otro.
 */
export const MAX_RETOS = 1000;
const retosAlta = almacenDeRetos<RetoAlta>(MAX_RETOS, VIDA_RETO);
const retosEntrada = almacenDeRetos<{ reto: string }>(MAX_RETOS, VIDA_RETO);

export const llaves = () =>
	db
		.select({
			id: s.llavesEmergencia.id,
			nombre: s.llavesEmergencia.nombre,
			registradaPor: s.llavesEmergencia.registradaPor,
			creada: s.llavesEmergencia.creada,
			ultimoUso: s.llavesEmergencia.ultimoUso
		})
		.from(s.llavesEmergencia)
		.orderBy(s.llavesEmergencia.creada);

/* ---------- códigos de alta (solo con acceso a la máquina) ---------- */

const hash = (c: string) => createHash('sha256').update(c).digest('hex');

export async function codigoValido(codigo: string | null) {
	if (!codigo) return false;
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'emergencia_alta'));
	const v = f?.valor as { hash: string; caduca: string } | undefined;
	if (!v || typeof v.hash !== 'string' || v.hash.length !== 64) return false;
	/* En tiempo constante, como los demás secretos (auditoría 2026-11-24, AUTH-03). */
	const iguales = timingSafeEqual(Buffer.from(v.hash, 'hex'), Buffer.from(hash(codigo), 'hex'));
	return iguales && Date.parse(v.caduca) > Date.now();
}

/*
 * Gasta el código de alta con el que se pidió el reto. Es un solo DELETE que
 * comprueba hash y caducidad: de dos registros en paralelo con el mismo
 * código solo uno lo consigue. false si ya se gastó, se cambió o caducó.
 */
async function gastarCodigo(hashCodigo: string) {
	const borradas = await db
		.delete(s.ajustes)
		.where(
			and(
				eq(s.ajustes.clave, 'emergencia_alta'),
				sql`${s.ajustes.valor}->>'hash' = ${hashCodigo}`,
				sql`(${s.ajustes.valor}->>'caduca')::timestamptz > now()`
			)
		)
		.returning({ clave: s.ajustes.clave });
	return borradas.length > 0;
}

/* Para las pruebas. */
export const _gastarCodigoAlta = (codigo: string) => gastarCodigo(hash(codigo));

/* ---------- registro ---------- */

/* `codigo`: el código de alta, ya comprobado, si quien registra no es un administrador. */
export async function opcionesRegistro(
	rpID: string,
	nombre: string,
	quien: string,
	codigo: string | null = null
) {
	const existentes = await llaves();
	const opciones = await generateRegistrationOptions({
		rpName: 'Sugardaddy',
		rpID,
		userName: `emergency · ${nombre}`,
		attestationType: 'none',
		excludeCredentials: existentes.map((l) => ({ id: l.id })),
		authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' }
	});
	return {
		opciones,
		reto: retosAlta.guardar({
			reto: opciones.challenge,
			nombre,
			quien,
			alta: codigo ? hash(codigo) : undefined
		})
	};
}

export async function registrar(
	retoId: string | undefined,
	respuesta: RegistrationResponseJSON,
	origen: string,
	rpID: string
) {
	const r = retosAlta.tomar(retoId);
	if (!r) return { ok: false as const, motivo: 'The challenge has expired. Start again.' };
	const conCodigo = !!r.alta;
	const v = await verifyRegistrationResponse({
		response: respuesta,
		expectedChallenge: r.reto,
		expectedOrigin: origen,
		expectedRPID: rpID,
		requireUserVerification: true
	}).catch((e: Error) => ({ verified: false as const, error: e.message }));
	if (!v.verified || !('registrationInfo' in v) || !v.registrationInfo)
		return { ok: false as const, motivo: 'The key did not pass verification.' };
	const { credential } = v.registrationInfo;
	/* El código vale para una sola llave: se gasta antes de guardarla. */
	if (r.alta && !(await gastarCodigo(r.alta)))
		return {
			ok: false as const,
			motivo: 'The enrollment code has already been used or has expired.'
		};
	await db.insert(s.llavesEmergencia).values({
		id: credential.id,
		clavePublica: Buffer.from(credential.publicKey).toString('base64'),
		contador: credential.counter,
		nombre: r.nombre,
		registradaPor: r.quien
	});
	await auditar(r.quien, 'emergency key registered', { nombre: r.nombre, conCodigo });
	return { ok: true as const };
}

/*
 * Cierra las sesiones abiertas con una entrada de emergencia que ya no vale
 * (la llave retirada o el código sustituido), salvo la de quien lo hace.
 */
async function cerrarSesionesEmergencia(oid: string, salvo: string | null) {
	await db
		.update(s.sesiones)
		.set({ cerrada: new Date() })
		.where(
			and(
				eq(s.sesiones.oid, oid),
				isNull(s.sesiones.cerrada),
				...(salvo ? [ne(s.sesiones.id, salvo)] : [])
			)
		);
}

export async function retirarLlave(quien: string, id: string, salvo: string | null = null) {
	const [f] = await db.delete(s.llavesEmergencia).where(eq(s.llavesEmergencia.id, id)).returning();
	if (f) {
		await cerrarSesionesEmergencia(`emergencia:${f.id}`, salvo);
		await auditar(quien, 'emergency key removed', { nombre: f.nombre });
	}
	return !!f;
}

/* ---------- entrada ---------- */

export async function opcionesEntrada(rpID: string) {
	const existentes = await llaves();
	if (existentes.length === 0) return null;
	const opciones = await generateAuthenticationOptions({
		rpID,
		userVerification: 'required',
		allowCredentials: existentes.map((l) => ({ id: l.id }))
	});
	return { opciones, reto: retosEntrada.guardar({ reto: opciones.challenge }) };
}

export async function verificarEntrada(
	retoId: string | undefined,
	respuesta: AuthenticationResponseJSON,
	origen: string,
	rpID: string
) {
	const r = retosEntrada.tomar(retoId);
	if (!r) return null;
	const [llave] = await db
		.select()
		.from(s.llavesEmergencia)
		.where(eq(s.llavesEmergencia.id, respuesta.id));
	if (!llave) return null;
	const v = await verifyAuthenticationResponse({
		response: respuesta,
		expectedChallenge: r.reto,
		expectedOrigin: origen,
		expectedRPID: rpID,
		requireUserVerification: true,
		credential: {
			id: llave.id,
			publicKey: new Uint8Array(Buffer.from(llave.clavePublica, 'base64')),
			counter: llave.contador
		}
	}).catch(() => ({ verified: false as const }));
	if (!v.verified || !('authenticationInfo' in v)) return null;
	await db
		.update(s.llavesEmergencia)
		.set({ contador: v.authenticationInfo.newCounter, ultimoUso: new Date() })
		.where(eq(s.llavesEmergencia.id, llave.id));
	/* Como con el código: la sesión que se abre ahora es la única de esta llave. */
	await cerrarSesionesEmergencia(`emergencia:${llave.id}`, null);
	return llave;
}

/* ---------- código de emergencia (se crea al instalar) ---------- */

/*
 * La otra forma de entrar si todo falla: un código que el instalador enseña una
 * sola vez y el cliente guarda fuera de la máquina. Vale para entrar como
 * administrador una vez; al usarlo se cambia por otro, que se enseña en ese
 * momento. Tiene 120 bits de azar, así que basta con su sha256 (no hay nada que
 * adivinar por fuerza bruta) y el freno es solo para no llenar la auditoría.
 *
 * scripts/codigo-emergencia.mjs (el que usa el instalador) repite el formato y
 * el hash: si cambian aquí, cambian allí.
 */
const AJUSTE_CODIGO = 'emergencia_codigo';
const ALFABETO = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function generarCodigoEmergencia() {
	const b = randomBytes(24);
	const c = Array.from(b, (x) => ALFABETO[x & 31]).join('');
	return c.match(/.{4}/g)!.join('-');
}

export const normalizarCodigo = (c: string) => c.toUpperCase().replace(/[^A-Z0-9]/g, '');
export const hashCodigoEmergencia = (c: string) => hash(normalizarCodigo(c));

export async function estadoCodigoEmergencia() {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, AJUSTE_CODIGO));
	const v = f?.valor as { creado: string; por: string } | undefined;
	return v ? { creado: v.creado, por: v.por } : null;
}

/* Crea (o sustituye) el código y lo devuelve en claro: es la única vez que se ve. */
export async function nuevoCodigoEmergencia(quien: string, salvo: string | null = null) {
	const codigo = generarCodigoEmergencia();
	const valor = {
		hash: hashCodigoEmergencia(codigo),
		creado: new Date().toISOString(),
		por: quien
	};
	await db
		.insert(s.ajustes)
		.values({ clave: AJUSTE_CODIGO, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	/* Las sesiones abiertas con el código anterior se cierran con él. */
	await cerrarSesionesEmergencia('emergencia:codigo', salvo);
	await auditar(quien, 'emergency code generated');
	return codigo;
}

/*
 * Solo por IP. Hubo también un tope de fallos entre todas las IP, pero lo
 * gastaba cualquiera sin tener ningún código y dejaba sin entrada de
 * emergencia a quien sí lo tiene. Con 120 bits de código, adivinarlo no es el
 * riesgo; el freno por IP basta para que no se pruebe a lo loco.
 */
const FALLOS_POR_IP = 5;
const VENTANA_FALLOS = 15 * 60_000;
/* Tope de redes recordadas: con una IPv6 por intento el mapa crecía sin fin. */
let maxRedes = 10_000;
const fallos = new Map<string, number[]>();

/*
 * Cuesta lo que caduca, no lo que hay: el Map conserva el orden del último fallo de cada red
 * (anotarFallo borra y vuelve a insertar), así que las redes sin fallos vivos están todas al
 * principio y se tiran desde allí hasta dar con una viva. Antes se recorrían y reescribían todas
 * en cada intento, con hasta 10.000 redes recordadas.
 */
function frenado(ip: string, ahora: number) {
	for (const [k, v] of fallos) {
		if (ahora - v[v.length - 1] < VENTANA_FALLOS) break;
		fallos.delete(k);
	}
	const propios = fallos.get(redDe(ip));
	return (propios?.filter((t) => ahora - t < VENTANA_FALLOS).length ?? 0) >= FALLOS_POR_IP;
}

function anotarFallo(ip: string, ahora: number) {
	const red = redDe(ip);
	const previos = fallos.get(red) ?? [];
	fallos.delete(red);
	fallos.set(red, [...previos, ahora].slice(-FALLOS_POR_IP));
	/* Se tira lo más antiguo (el Map conserva el orden de inserción). */
	while (fallos.size > maxRedes) fallos.delete(fallos.keys().next().value as string);
}

export function _tamanoFallos() {
	return fallos.size;
}

/* Solo para las pruebas: bajar el tope para no tener que dar miles de vueltas. */
export function _topeFallos(n: number) {
	maxRedes = n;
}

export function _olvidarFallos() {
	fallos.clear();
}

/*
 * Entrar con el código. Se gasta de forma atómica (solo borra la fila si el hash
 * coincide), así que dos peticiones a la vez no entran las dos. Si vale, deja
 * puesto el siguiente y lo devuelve para enseñarlo.
 */
export async function canjearCodigoEmergencia(codigo: string, ip: string, ahora = Date.now()) {
	if (frenado(ip, ahora)) return { ok: false as const, motivo: 'frenado' as const };
	const limpio = normalizarCodigo(codigo);
	const gastado =
		limpio.length === 24
			? await db
					.delete(s.ajustes)
					.where(
						and(
							eq(s.ajustes.clave, AJUSTE_CODIGO),
							sql`${s.ajustes.valor}->>'hash' = ${hash(limpio)}`
						)
					)
					.returning()
			: [];
	if (gastado.length === 0) {
		anotarFallo(ip, ahora);
		await auditar('anonymous', 'emergency code rejected', { ip });
		return { ok: false as const, motivo: 'invalido' as const };
	}
	await auditar('emergency · code', 'EMERGENCY SIGN-IN', { via: 'code', ip });
	return { ok: true as const, nuevo: await nuevoCodigoEmergencia('emergency · code') };
}

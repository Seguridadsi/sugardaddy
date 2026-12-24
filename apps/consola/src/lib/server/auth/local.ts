// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Login local de la consola: usuario y contraseña guardados en el propio nodo,
 * para quien no quiere (o no puede) federar con Entra ID. Convive con Entra; la
 * elección se hace al instalar (docs/diseno/auth-login.md). La entrada de
 * emergencia con llave FIDO2 sigue estando en los dos modos.
 *
 * Reglas que no se tocan:
 *  - La contraseña NUNCA se guarda en claro ni cifrada de forma reversible: solo
 *    un hash scrypt con sal por usuario. La comprobación es en tiempo constante.
 *  - El freno a la fuerza bruta (intentos + bloqueo creciente) vive en la base
 *    de datos del nodo, así que aguanta reinicios.
 *  - Entrar da una sesión normal (sesion.ts) con oid `local:<id>`.
 *
 * El formato del hash lo comparte el sembrado del primer administrador
 * (scripts/preparar-base.mjs): si cambia aquí, cámbialo también allí.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { comprobarClave, comprobarClaveAsync, hashClave } from '@sugardaddy/entra/clave';
import { env } from '#lib/server/entorno.ts';
import { and, eq, isNull, lte, ne, or, sql } from 'drizzle-orm';
import { db, schema as s } from '../db';
import { auditar } from '../consultas';
import { ROLES, type Rol } from './permisos';
import type { Identidad } from './entra';
import { apuntarLocal, olvidarLocal, rolesLocal } from '../revision-accesos';
import { revocarTokensApiDeOid } from './revocar-tokens';

/* Longitud mínima de contraseña. Mejor una frase larga que reglas de símbolos. */
export const MIN_CLAVE = 12;

/* Freno a la fuerza bruta: a partir de UMBRAL fallos, bloqueo que crece hasta el tope. */
const UMBRAL = 5;
const BLOQUEO_MAX_MS = 15 * 60_000;
function bloqueoMs(fallos: number) {
	if (fallos < UMBRAL) return 0;
	return Math.min(BLOQUEO_MAX_MS, 30_000 * 2 ** (fallos - UMBRAL));
}

const norma = (u: string) => u.trim().toLowerCase();
/* De 3 a 32: letras, números, punto, guion o guion bajo; empieza y acaba en letra o número. */
const USUARIO_RE = /^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/;
export const usuarioValido = (u: string) => USUARIO_RE.test(norma(u));

/*
 * Correo de recuperación: cada usuario local necesita uno de verdad, porque es
 * adonde va el código si pierde la contraseña (/sign-in/recover). El primer
 * administrador nace con «admin@local» (el instalador no lo sabe), así que la
 * consola se lo pide al entrar. Basta con «algo@dominio.tld» sin espacios: si el
 * buzón existe ya lo dirá el correo que le llegue.
 */
const CORREO_RE = /^[^\s@]{1,64}@[^\s@]+\.[^\s@.]{2,}$/;
export const correoValido = (c: string) => c.trim().length <= 254 && CORREO_RE.test(c.trim());

/*
 * Encendido con LOGIN_LOCAL=1, en Community y en Cloud (entra con login local o
 * con su propio Entra, docs/diseno/identidad-clientes.md §1): así no se queda sin
 * entrada aunque su instalación no pasara LOGIN_LOCAL, ni aunque su .env aún
 * traiga los ENTRA_* del modelo antiguo (se ignoran). LOGIN_LOCAL=0 lo apaga a
 * propósito.
 */
export function loginLocalHabilitado() {
	if (env.LOGIN_LOCAL === '1' || env.EDICION === 'community') return true;
	return env.EDICION === 'cloud' && env.LOGIN_LOCAL !== '0';
}

/* ---------- hash de contraseñas (scrypt) ---------- */

/*
 * Vive en @sugardaddy/entra/clave: el mismo formato para la consola y para la
 * entrada de emergencia del panel central.
 */
export { comprobarClave, comprobarClaveAsync, hashClave };

/*
 * Un hash de descarte, para gastar el mismo tiempo cuando el usuario no existe:
 * así no se distingue «usuario desconocido» de «contraseña mala» por el reloj.
 */
const HASH_FALSO = hashClave(randomBytes(18).toString('base64url'));

/* ---------- entrada ---------- */

export type ResultadoEntrada =
	| { ok: true; identidad: Identidad; id: string; debeCambiar: boolean; pideCorreo: boolean }
	| { ok: false; motivo: 'credenciales' | 'bloqueado'; hasta?: Date };

export function identidadDe(u: {
	id: string;
	correo: string;
	nombre: string;
	roles: string[];
}): Identidad {
	const roles = u.roles.filter((r): r is Rol => (ROLES as readonly string[]).includes(r));
	return { oid: `local:${u.id}`, correo: u.correo, nombre: u.nombre, roles, soporte: false };
}

/*
 * Gasta un intento ANTES de mirar la contraseña, de forma atómica y solo si no
 * está bloqueado: la misma sentencia mira el bloqueo y suma, así que varios
 * intentos a la vez no ven todos «sin bloquear» (Postgres vuelve a evaluar la
 * condición de cada uno tras el anterior). Si con este llega al umbral, el
 * bloqueo se pone ya; si la contraseña resulta buena, verificar lo quita.
 * false si estaba bloqueado: entonces ni se mira la contraseña.
 */
async function gastarIntento(
	id: string,
	ahora: number,
	cual: 'clave' | 'factor' = 'clave'
): Promise<boolean> {
	const u = s.usuariosLocales;
	const momento = new Date(ahora);
	/*
	 * Dos frenos, cada uno con su contador: el de la contraseña y el del segundo
	 * factor. Si compartieran contador, cada contraseña buena (que pone a cero el
	 * suyo) daría al que la sabe otra tanda de códigos: sin límite (auditoría C04).
	 */
	const [n, hasta] =
		cual === 'clave'
			? [u.intentosFallidos, u.bloqueadoHasta]
			: [u.intentosSegundoFactor, u.segundoFactorBloqueadoHasta];
	/*
	 * El bloqueo va en la MISMA sentencia que el intento: si se pusiera después,
	 * entre una y otra cabrían más intentos en paralelo. Su duración es la de
	 * bloqueoMs, en segundos: 30 · 2^(fallos − UMBRAL), hasta BLOQUEO_MAX_MS.
	 * El exponente va topado: con miles de fallos power() desborda el double y
	 * Postgres da error en vez de topar, y la cuenta no volvería a entrar nunca.
	 */
	const contador = sql`${n} + 1`;
	const bloqueo = sql`case when ${n} + 1 >= ${UMBRAL}
				then ${momento.toISOString()}::timestamptz + make_interval(secs => least(${BLOQUEO_MAX_MS / 1000}, 30 * power(2, least(${n} + 1 - ${UMBRAL}, 10))))
				else ${hasta} end`;
	const [fila] = await db
		.update(u)
		.set(
			cual === 'clave'
				? { intentosFallidos: contador, bloqueadoHasta: bloqueo }
				: { intentosSegundoFactor: contador, segundoFactorBloqueadoHasta: bloqueo }
		)
		.where(and(eq(u.id, id), or(isNull(hasta), lte(hasta, momento))))
		.returning({ id: u.id });
	return !!fila;
}

export async function verificar(usuario: string, clave: string): Promise<ResultadoEntrada> {
	const nombreU = norma(usuario);
	const [u] = nombreU
		? await db.select().from(s.usuariosLocales).where(eq(s.usuariosLocales.usuario, nombreU))
		: [];
	const ahora = Date.now();

	/*
	 * Bloqueado por intentos: ni se mira la contraseña. Pero se gasta el mismo scrypt
	 * (con el hash de descarte): sin él, una respuesta sin scrypt solo da un usuario que
	 * existe y está bloqueado, y quien falla cinco veces con un nombre sabría por el
	 * reloj que existe (auditoría 2026-12-06).
	 */
	if (u && !(await gastarIntento(u.id, ahora))) {
		await comprobarClaveAsync(clave, HASH_FALSO);
		const [b] = await db
			.select({ hasta: s.usuariosLocales.bloqueadoHasta })
			.from(s.usuariosLocales)
			.where(eq(s.usuariosLocales.id, u.id));
		return { ok: false, motivo: 'bloqueado', hasta: b?.hasta ?? undefined };
	}

	/* Siempre se calcula un scrypt (con el hash real o con el falso): tiempo constante. */
	const correcto = (await comprobarClaveAsync(clave, u?.claveHash ?? HASH_FALSO)) && !!u;

	if (!u || !correcto) return { ok: false, motivo: 'credenciales' };

	await db
		.update(s.usuariosLocales)
		.set({ intentosFallidos: 0, bloqueadoHasta: null, ultimoAcceso: new Date(ahora) })
		.where(eq(s.usuariosLocales.id, u.id));
	return {
		ok: true,
		id: u.id,
		debeCambiar: u.debeCambiar,
		pideCorreo: !correoValido(u.correo),
		identidad: identidadDe(u)
	};
}

/* ---------- antes de entrar: contraseña de un solo uso y correo de recuperación ---------- */

/*
 * Un reto de un solo uso para el cambio forzado: al entrar con una contraseña de
 * un solo uso, la consola no abre sesión todavía; guarda aquí el id del usuario
 * y manda a /sign-in/change. Vive en memoria y dura poco, como los retos de la
 * entrada de emergencia; si el proceso se reinicia, se vuelve a entrar.
 */
/* La cookie del cambio forzado vive solo bajo /sign-in (la leen /sign-in y /sign-in/change). */
/*
 * `__Host-` (Secure, Path=/, sin Domain): el valor es un id sin atar a la sesión ni
 * firmado, así que otro nombre de la misma zona (otro `*.nodos.seguridadsi.com`) no
 * debe poder fijarlo con Domain.
 */
export const COOKIE_CAMBIO = '__Host-sd_cambio';

const VIDA_RETO = 10 * 60_000;
/* `factor`: el segundo factor con el que ya pasó (segundo-factor.ts), para apuntarlo en la sesión. */
const retosCambio = new Map<
	string,
	{ id: string; factor: string | null; caduca: number; version?: string | null }
>();

/*
 * La versión de la contraseña de un usuario: cambia con cada cambio,
 * restablecimiento o recuperación (también el de scripts/clave.mjs, que corre en
 * otro proceso). Los pasos de la entrada y los retos de cambio la guardan al
 * abrirse y, si al usarlos ya no cuadra, no valen: quien empezó a entrar con la
 * contraseña de antes no sigue tras restablecerla (auditoría C06). null si el
 * usuario ya no existe.
 */
export async function versionClave(id: string): Promise<string | null> {
	const [u] = await db
		.select({ h: s.usuariosLocales.claveHash })
		.from(s.usuariosLocales)
		.where(eq(s.usuariosLocales.id, id));
	return u ? createHash('sha256').update(u.h).digest('base64url') : null;
}

export function abrirRetoCambio(
	idUsuario: string,
	factor: string | null = null,
	version?: string | null
): string {
	for (const [k, v] of retosCambio) if (v.caduca < Date.now()) retosCambio.delete(k);
	const reto = randomBytes(24).toString('base64url');
	retosCambio.set(reto, { id: idUsuario, factor, caduca: Date.now() + VIDA_RETO, version });
	return reto;
}

/* Como retoCambio, pero además la contraseña tiene que ser la misma que al abrirlo. */
export async function retoCambioVigente(reto: string | undefined): Promise<string | null> {
	const id = retoCambio(reto);
	if (!id) return null;
	const v = retosCambio.get(reto!);
	if (!v?.version || v.version !== (await versionClave(id))) {
		retosCambio.delete(reto!);
		return null;
	}
	return id;
}

/* El segundo factor que ya pasó quien tiene este reto de cambio (null si ninguno). */
export const factorRetoCambio = (reto: string | undefined) =>
	(reto && retosCambio.get(reto)?.factor) || null;

/* Lee el id del usuario sin gastar el reto (para pintar la página y reintentar). */
export function retoCambio(reto: string | undefined): string | null {
	if (!reto) return null;
	const v = retosCambio.get(reto);
	if (!v) return null;
	if (v.caduca < Date.now()) {
		retosCambio.delete(reto);
		return null;
	}
	return v.id;
}

export function cerrarRetoCambio(reto: string | undefined) {
	if (reto) retosCambio.delete(reto);
}

/* Lo que le falta a un usuario para poder entrar: cambiar la contraseña, poner un correo o las dos. */
export async function pendientesAlEntrar(
	id: string
): Promise<{ usuario: string; clave: boolean; correo: boolean } | null> {
	const [u] = await db
		.select({
			usuario: s.usuariosLocales.usuario,
			debeCambiar: s.usuariosLocales.debeCambiar,
			correo: s.usuariosLocales.correo
		})
		.from(s.usuariosLocales)
		.where(eq(s.usuariosLocales.id, id));
	return u ? { usuario: u.usuario, clave: u.debeCambiar, correo: !correoValido(u.correo) } : null;
}

/* Fija el correo de recuperación de un usuario (el suyo propio o el forzado al entrar). */
/* ¿Es esta la contraseña de ahora de ese usuario? Para lo que se pide con la sesión abierta y además la contraseña. */
export async function claveCorrecta(id: string, clave: string): Promise<boolean> {
	return (await claveConFreno(id, clave)) === 'bien';
}

/*
 * La contraseña actual, con el mismo freno que la entrada: cada intento cuenta y,
 * bloqueado, ni se mira. Si no, con una sesión abierta se podría adivinar la
 * contraseña sin límite desde el cambio de correo o de contraseña.
 */
async function claveConFreno(
	id: string,
	clave: string
): Promise<'bien' | 'mal' | 'bloqueado' | 'no-existe'> {
	const [u] = await db
		.select({ claveHash: s.usuariosLocales.claveHash })
		.from(s.usuariosLocales)
		.where(eq(s.usuariosLocales.id, id));
	if (!u) return 'no-existe';
	if (!(await gastarIntento(id, Date.now()))) return 'bloqueado';
	if (!(await comprobarClaveAsync(clave, u.claveHash))) return 'mal';
	await db
		.update(s.usuariosLocales)
		.set({ intentosFallidos: 0, bloqueadoHasta: null })
		.where(eq(s.usuariosLocales.id, id));
	return 'bien';
}

/*
 * El mismo freno para el segundo factor (segundo-factor.ts): cada código o
 * passkey que se prueba gasta un intento del usuario y, bloqueado, ni se mira.
 * Así seis cifras no se adivinan probando, tampoco reiniciando la entrada.
 */
export const intentoSegundoFactor = (id: string) => gastarIntento(id, Date.now(), 'factor');

/* Tras un segundo factor bueno: los dos frenos a cero. */
export async function sinFallos(id: string) {
	await db
		.update(s.usuariosLocales)
		.set({
			intentosFallidos: 0,
			bloqueadoHasta: null,
			intentosSegundoFactor: 0,
			segundoFactorBloqueadoHasta: null
		})
		.where(eq(s.usuariosLocales.id, id));
}

export async function cambiarCorreo(
	quien: string,
	id: string,
	correo: string
): Promise<{ ok: true; identidad: Identidad } | { ok: false; error: string }> {
	const limpio = correo.trim();
	if (!correoValido(limpio))
		return { ok: false, error: 'Enter a valid email address, such as name@company.com.' };
	const [u] = await db
		.update(s.usuariosLocales)
		.set({ correo: limpio })
		.where(eq(s.usuariosLocales.id, id))
		.returning();
	if (!u) return { ok: false, error: 'The user no longer exists.' };
	await auditar(quien, 'recovery email changed', { usuario: u.usuario });
	return { ok: true, identidad: identidadDe(u) };
}

/*
 * Cierra las sesiones abiertas de un usuario local (salvo, si se dice, la de quien
 * hace el cambio): al cambiarle o restablecerle la contraseña o al quitarlo, quien
 * tuviera una sesión abierta con la contraseña de antes ya no sigue dentro.
 */
export async function cerrarSesionesDe(
	id: string,
	salvo?: string,
	bd: Pick<typeof db, 'update'> = db
) {
	await bd
		.update(s.sesiones)
		.set({ cerrada: new Date() })
		.where(
			and(
				eq(s.sesiones.oid, `local:${id}`),
				isNull(s.sesiones.cerrada),
				...(salvo ? [ne(s.sesiones.id, salvo)] : [])
			)
		);
}

export async function cambiarClave(
	id: string,
	nueva: string
): Promise<{ ok: true; identidad: Identidad } | { ok: false; error: string }> {
	if (nueva.length < MIN_CLAVE)
		return { ok: false, error: `The password needs at least ${MIN_CLAVE} characters.` };
	return cambiarClaveHash(id, hashClave(nueva));
}

/*
 * Lo mismo con el hash ya hecho: la recuperación por correo de una cuenta con
 * segundo factor guarda el hash de la nueva en el paso de entrada y solo lo
 * escribe al superar el factor (segundo-factor.ts, auditoría C41).
 */
export async function cambiarClaveHash(
	id: string,
	claveHash: string
): Promise<{ ok: true; identidad: Identidad } | { ok: false; error: string }> {
	const [u] = await db
		.update(s.usuariosLocales)
		.set({
			claveHash,
			debeCambiar: false,
			intentosFallidos: 0,
			bloqueadoHasta: null
		})
		.where(eq(s.usuariosLocales.id, id))
		.returning();
	if (!u) return { ok: false, error: 'The user no longer exists.' };
	await cerrarSesionesDe(id);
	return { ok: true, identidad: identidadDe(u) };
}

/* ---------- autogestión (el propio usuario, login local) ---------- */

/*
 * El usuario cambia su PROPIA contraseña: pide la actual y la comprueba antes de
 * tocar nada (al revés que cambiarClave, que es para el cambio forzado tras un
 * restablecimiento y NO pide la actual). No toca roles ni bloqueo.
 */
export async function cambiarClavePropia(
	quien: string,
	id: string,
	actual: string,
	nueva: string,
	sesionActual?: string
): Promise<{ ok: true } | { ok: false; error: string }> {
	if (nueva.length < MIN_CLAVE)
		return { ok: false, error: `The password needs at least ${MIN_CLAVE} characters.` };
	if (nueva === actual)
		return { ok: false, error: 'The new password must be different from the current one.' };
	const r = await claveConFreno(id, actual);
	if (r === 'no-existe') return { ok: false, error: 'The user no longer exists.' };
	if (r === 'bloqueado')
		return { ok: false, error: 'Too many attempts. Wait a few minutes and try again.' };
	if (r === 'mal') return { ok: false, error: 'The current password is incorrect.' };
	await db
		.update(s.usuariosLocales)
		.set({ claveHash: hashClave(nueva), debeCambiar: false })
		.where(eq(s.usuariosLocales.id, id));
	/* Las demás sesiones suyas se cierran: si alguien más tenía una, ya no. */
	await cerrarSesionesDe(id, sesionActual);
	/* En la auditoría no va la contraseña, claro: solo que la cambió él mismo. */
	await auditar(quien, 'own password changed');
	return { ok: true };
}

/* El usuario cambia su propio nombre mostrado (no el de usuario de la entrada). */
export async function cambiarNombrePropio(
	quien: string,
	id: string,
	nombre: string
): Promise<{ ok: true; nombre: string } | { ok: false; error: string }> {
	const limpio = nombre.trim();
	if (!limpio) return { ok: false, error: 'The name cannot be empty.' };
	if (limpio.length > 80) return { ok: false, error: 'The name is too long (maximum 80).' };
	const [u] = await db
		.update(s.usuariosLocales)
		.set({ nombre: limpio })
		.where(eq(s.usuariosLocales.id, id))
		.returning({ id: s.usuariosLocales.id });
	if (!u) return { ok: false, error: 'The user no longer exists.' };
	await auditar(quien, 'own name changed');
	return { ok: true, nombre: limpio };
}

/* ---------- gestión (desde la consola, solo admin) ---------- */

export const listar = () =>
	db
		.select({
			id: s.usuariosLocales.id,
			usuario: s.usuariosLocales.usuario,
			nombre: s.usuariosLocales.nombre,
			correo: s.usuariosLocales.correo,
			roles: s.usuariosLocales.roles,
			debeCambiar: s.usuariosLocales.debeCambiar,
			/* Bloqueado por cualquiera de los dos frenos (greatest no cuenta los nulos). */
			bloqueadoHasta:
				sql<Date | null>`greatest(${s.usuariosLocales.bloqueadoHasta}, ${s.usuariosLocales.segundoFactorBloqueadoHasta})`.mapWith(
					s.usuariosLocales.bloqueadoHasta
				),
			creada: s.usuariosLocales.creada,
			ultimoAcceso: s.usuariosLocales.ultimoAcceso
		})
		.from(s.usuariosLocales)
		.orderBy(s.usuariosLocales.usuario);

export const hayUsuarios = async () =>
	(await db.select({ id: s.usuariosLocales.id }).from(s.usuariosLocales).limit(1)).length > 0;

function limpiarRoles(roles: string[]): Rol[] {
	return [...new Set(roles.filter((r): r is Rol => (ROLES as readonly string[]).includes(r)))];
}

export async function crear(
	quien: string,
	datos: { usuario: string; nombre: string; correo: string; roles: string[]; clave: string }
): Promise<{ ok: true; id: string } | { ok: false; error: string }> {
	const usuario = norma(datos.usuario);
	if (!usuarioValido(usuario))
		return {
			ok: false,
			error:
				'The username must be 3 to 32 characters: letters, numbers, dots, hyphens or underscores.'
		};
	if (!correoValido(datos.correo))
		return {
			ok: false,
			error:
				'An email address is required (name@company.com): the code is sent there if the password is lost.'
		};
	if (datos.clave.length < MIN_CLAVE)
		return { ok: false, error: `The password needs at least ${MIN_CLAVE} characters.` };
	const roles = limpiarRoles(datos.roles);
	if (roles.length === 0) return { ok: false, error: 'Assign at least one role.' };
	const id = randomUUID();
	try {
		await db.insert(s.usuariosLocales).values({
			id,
			usuario,
			nombre: datos.nombre.trim() || usuario,
			correo: datos.correo.trim(),
			claveHash: hashClave(datos.clave),
			roles,
			debeCambiar: true,
			creadaPor: quien
		});
	} catch {
		return { ok: false, error: 'A user with that name already exists.' };
	}
	await auditar(quien, 'local user created', { usuario, roles });
	await apuntarLocal({
		id,
		correo: datos.correo.trim(),
		nombre: datos.nombre.trim() || usuario,
		roles
	});
	return { ok: true, id };
}

/*
 * La guarda de «no quedarse sin ningún administrador» se comprueba y se aplica
 * dentro de la MISMA transacción, bloqueando las filas (`for update`): así dos
 * peticiones a la vez (quitar admin a uno y retirar al otro) se serializan y no
 * pueden dejar el nodo con cero administradores entre las dos.
 */

/* Revocar los tokens de un usuario local: la consulta vive en revocar-tokens.ts, por oid. */
export const revocarTokensApiDe = (quien: string, id: string, motivo: string) =>
	revocarTokensApiDeOid(quien, `local:${id}`, motivo);

export async function fijarRoles(
	quien: string,
	id: string,
	roles: string[]
): Promise<{ ok: true } | { ok: false; error: string }> {
	const limpios = limpiarRoles(roles);
	if (limpios.length === 0) return { ok: false, error: 'Leave at least one role.' };
	const r = await db.transaction(async (tx) => {
		const filas = await tx
			.select({ id: s.usuariosLocales.id, roles: s.usuariosLocales.roles })
			.from(s.usuariosLocales)
			.for('update');
		const actual = filas.find((f) => f.id === id);
		if (!actual) return { ok: false as const, error: 'That user no longer exists.' };
		const admins = filas.filter((f) => f.roles.includes('admin')).length;
		if (actual.roles.includes('admin') && !limpios.includes('admin') && admins <= 1)
			return {
				ok: false as const,
				error:
					'This is the only local administrator: make someone else an administrator before removing admin.'
			};
		await tx.update(s.usuariosLocales).set({ roles: limpios }).where(eq(s.usuariosLocales.id, id));
		return { ok: true as const };
	});
	if (r.ok) {
		await auditar(quien, 'local user roles changed', { id, roles: limpios });
		await rolesLocal(id, limpios);
		/* Sin el rol que hacía falta para crearlos, sus tokens de API se revocan. */
		if (!limpios.includes('admin'))
			await revocarTokensApiDe(quien, id, 'creator is no longer an administrator');
	}
	return r;
}

export async function restablecer(
	quien: string,
	id: string,
	clave: string
): Promise<{ ok: true } | { ok: false; error: string }> {
	if (clave.length < MIN_CLAVE)
		return { ok: false, error: `The password needs at least ${MIN_CLAVE} characters.` };
	const [u] = await db
		.update(s.usuariosLocales)
		.set({
			claveHash: hashClave(clave),
			debeCambiar: true,
			intentosFallidos: 0,
			bloqueadoHasta: null,
			intentosSegundoFactor: 0,
			segundoFactorBloqueadoHasta: null
		})
		.where(eq(s.usuariosLocales.id, id))
		.returning({ usuario: s.usuariosLocales.usuario });
	if (!u) return { ok: false, error: 'That user no longer exists.' };
	await cerrarSesionesDe(id);
	/* Restablecer es lo que se hace con una cuenta que quizá está en otras manos: fuera sus tokens. */
	await revocarTokensApiDe(quien, id, 'creator password reset');
	await auditar(quien, 'local user password reset', { usuario: u.usuario });
	return { ok: true };
}

export async function retirar(
	quien: string,
	id: string
): Promise<{ ok: true } | { ok: false; error: string }> {
	const r = await db.transaction(async (tx) => {
		const filas = await tx
			.select({
				id: s.usuariosLocales.id,
				roles: s.usuariosLocales.roles,
				usuario: s.usuariosLocales.usuario
			})
			.from(s.usuariosLocales)
			.for('update');
		const u = filas.find((f) => f.id === id);
		if (!u) return { ok: false as const, error: 'That user no longer exists.' };
		const admins = filas.filter((f) => f.roles.includes('admin')).length;
		if (u.roles.includes('admin') && admins <= 1)
			return {
				ok: false as const,
				error: 'This is the only local administrator: it cannot be removed.'
			};
		await tx.delete(s.usuariosLocales).where(eq(s.usuariosLocales.id, id));
		await cerrarSesionesDe(id, undefined, tx);
		await tx.delete(s.preferenciasUsuario).where(eq(s.preferenciasUsuario.oid, `local:${id}`));
		return { ok: true as const, usuario: u.usuario };
	});
	if (r.ok) {
		await auditar(quien, 'local user removed', { usuario: r.usuario });
		await olvidarLocal(id);
		await revocarTokensApiDe(quien, id, 'creator removed');
	}
	return r.ok ? { ok: true } : r;
}

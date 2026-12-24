// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Tokens de la API pública y del MCP de control (D8). Van en las dos ediciones
 * (Kino, 2026-11-28); construir-community.sh solo quita lo que se apoya en piezas
 * de Cloud (alertas, informe mensual, app móvil).
 *
 * Un token lo crea un administrador desde Ajustes → API y se enseña una sola
 * vez. Se guarda solo su sha256 (tiene 256 bits de azar: un hash lento no
 * añade nada y frenaría cada petición). Lleva nombre, alcance, caducidad
 * opcional y la fecha de su último uso.
 *
 * Un token PERSONAL vale lo que valga quien lo creó, y se mira en CADA
 * petición, no al crearlo:
 * - usuario local (`local:<id>`): tiene que seguir existiendo, seguir siendo
 *   administrador y el login local seguir encendido;
 * - usuario de Entra: el nodo no puede preguntar a Entra si la cuenta sigue
 *   activa, así que se miran los roles de su ÚLTIMA entrada en la consola, y
 *   esa entrada tiene que ser de los últimos VIGENCIA_ENTRA_DIAS (7). Quien deja
 *   de ser administrador en Entra lo pierde al volver a entrar; quien ya no
 *   puede entrar (cuenta desactivada) lo pierde a los 7 días de su última
 *   entrada como mucho. Además, su token caduca siempre (90 días como mucho).
 * Quitar a un usuario local, restablecer su contraseña o quitarle el rol de
 * administrador revoca sus tokens de verdad (auth/local.ts, revocarTokensApiDe).
 * Las entradas de emergencia y de soporte son pasajeras y no crean tokens.
 *
 * Las CUENTAS DE SERVICIO (tipo «servicio») son la excepción, a propósito: una
 * integración (SIEM, SOAR) no tiene que caer porque quien la dio de alta cambie
 * de puesto, así que en cada petición no se mira a nadie. A cambio, y para que
 * no sirvan de puerta trasera:
 * - caducan siempre, en 30 o 90 días como mucho, y no se alargan;
 * - pueden ir atadas a unas redes de origen;
 * - como mucho hay MAX_CUENTAS_SERVICIO activas, y cualquier administrador las
 *   ve, las revoca y las rota; crearlas y rotarlas va a la auditoría con la
 *   clase auditoria.token-api (severidad alta), que llega a las salidas de
 *   avisos y al SIEM de los administradores (salidas/auditoria.ts);
 * - dependen de una persona, su «propietario»: quien la creó o, desde que otro
 *   administrador la rota, ese. Si a ese usuario local se le borra, se le quita
 *   el rol de administrador o se le restablece o recupera la contraseña, la
 *   cuenta se revoca con sus tokens (auth/local.ts, revocarTokensApiDe). Rotar es
 *   hacerse cargo de ella.
 * - su huella se guarda con el prefijo «svc:»: una consola anterior a la 0071,
 *   que no sabe de redes ni de caducidad obligatoria, no la encuentra y la
 *   rechaza (falla cerrado si el nodo vuelve atrás).
 * «Revoke all API access» (revocarTodo) las corta todas, con todo lo demás.
 */
import { createHash, randomBytes } from 'node:crypto';
import { and, desc, eq, gt, inArray, isNull, or } from 'drizzle-orm';
import { contenidaEn } from '@sugardaddy/canal';
import { puede } from '#lib/permisos.ts';
import { db, schema as s } from '../db';
import { auditar } from '../consultas';
import { loginLocalHabilitado } from '../auth/local';
import { Freno, redDe } from '../auth/freno';
import { entradaValida } from '../acceso';
import { normalizarIp } from '../buscar-ip';
import { quitarDeCentral } from './push-central';
import { leerHerramientas } from './herramientas';
import { anotarUso } from './uso-api';

/* Quitar de la central, por detrás: revocar no espera a la red (lo que no llegue se reintenta). */
const soltarDeCentral = (pushTokens: string[]) =>
	void quitarDeCentral(pushTokens).catch((e) => console.error('[push]', e));

/*
 * Los alcances que existen. «read» lo lleva todo token: leer sensores, trampas,
 * alertas y cobertura, y las herramientas del MCP guiado que solo proponen
 * (validate_coverage, propose_artifact, draft_deployment). «propose» se añade
 * aparte y solo deja una cosa más: guardar una petición de despliegue que un
 * administrador aprobará o rechazará en la consola (request_approval). Ningún
 * alcance despliega ni aprueba: eso solo lo hace una persona con su sesión.
 * Separados para que un token de lectura que se escape no pueda llenar la
 * bandeja del administrador de peticiones.
 *
 * «write» se añade aparte, solo si quien lo crea lo marca, y deja escribir lo
 * que escribe un analista al trabajar una alerta, y NADA más (escritura.ts):
 * atender, cerrar y reabrir una alerta (incidente), añadirle una nota y poner o
 * quitar el triaje de un evento. Ningún alcance silencia orígenes, para o
 * quita trampas o sensores, cambia ajustes, lanza respuestas o despliega: un
 * token robado no puede apagar la detección.
 */
/*
 * «test» (Kino, 2026-12-20) deja una sola cosa: probar una trampa con el toque
 * inocuo (probar-decoy.ts), para un agente que solo verifica
 * cobertura y no debe poder cerrar alertas. «write» sigue dándola (ya la daba
 * antes): no se rompe ningún token. Como el alcance es una lista JSON, no hay
 * migración. Un token con «write» no necesita «test» y no se le añade.
 */
/*
 * «deploy» (Kino, 2026-11-28) se añade aparte, solo si quien lo crea lo marca,
 * y SOLO en un token personal: despliega trampas sin aprobación
 * (deploy_decoys, desplegar.ts), con las mismas comprobaciones que aprobar una
 * petición y el alta normal. Un token así caduca siempre, en
 * CADUCIDAD_MAX_DESPLEGAR_DIAS como mucho, y cada despliegue va a la auditoría
 * con severidad alta (auditoria.despliegue-api): les llega a los
 * administradores por sus salidas. Desplegar solo añade trampas: no quita,
 * para ni cambia ninguna, ni toca ajustes.
 */
export const ALCANCES = ['read', 'propose', 'write', 'test', 'deploy'] as const;
export type Alcance = (typeof ALCANCES)[number];
export const esAlcance = (x: unknown): x is Alcance =>
	typeof x === 'string' && (ALCANCES as readonly string[]).includes(x);

/* El prefijo dice qué es si aparece en un registro o en un repositorio (los escáneres de secretos lo buscan). */
export const PREFIJO = 'sdapi_';
const FORMATO = /^sdapi_[A-Za-z0-9_-]{43}$/;
export const VIGENCIA_ENTRA_DIAS = 7;
export const CADUCIDADES_DIAS = [30, 90, 365] as const;
/* Un creador de Entra no puede dar un token sin caducidad ni de más de esto. */
export const CADUCIDAD_MAX_ENTRA_DIAS = 90;
/* Un token que despliega sin aprobación caduca siempre, y como mucho en esto. */
export const CADUCIDAD_MAX_DESPLEGAR_DIAS = 90;
/* Tokens activos por persona: un agente o un script cada uno, no una colección. */
export const MAX_TOKENS_ACTIVOS = 10;
export const esCreadorLocal = (oid: string) => oid.startsWith('local:');
export const MAX_NOMBRE = 80;

/* Cuentas de servicio: caducidad obligatoria y corta (90 días como mucho), tope del nodo y redes. */
export const CADUCIDADES_SERVICIO_DIAS = [30, 90] as const;
export const CADUCIDAD_SERVICIO_DEFECTO = 90;
export const MAX_CUENTAS_SERVICIO = 20;
export const MAX_REDES = 20;
/* Al rotar: el secreto anterior deja de valer ya (por defecto) o vale 24 horas más si se elige. */
export const GRACIAS_ROTAR_HORAS = [0, 24] as const;
/* La huella de un secreto de cuenta de servicio, distinta de la de un token personal. */
export const PREFIJO_HUELLA_SERVICIO = 'svc:';
export const huellaServicio = (t: string) => PREFIJO_HUELLA_SERVICIO + hashToken(t);
/* Una cuenta de servicio con «write» sin redes de origen no escribe. */
export const SIN_REDES_ESCRIBE =
	'A service account with the write scope needs at least one source address or network.';
/* Desde cuántos días antes de caducar se avisa en la lista. */
export const AVISO_CADUCIDAD_DIAS = 7;

/*
 * Límite por token: 120 peticiones por minuto. Un cliente MCP hace unas pocas
 * por pregunta; un script que consulte cada pocos segundos cabe de sobra. Lo
 * que frena es un bucle desbocado que llenaría la auditoría (cada uso deja su
 * línea). Aparte, 30 intentos con un token que no vale por minuto y por IP.
 */
export const LIMITE_POR_MINUTO = 120;
export const frenoToken = new Freno(LIMITE_POR_MINUTO, 60_000);
export const frenoFallos = new Freno(30, 60_000);
/*
 * Las escrituras, con su propio límite por token y más bajo: un SOAR atiende o
 * cierra alertas de una en una; un bucle (o un agente engañado) que cerrara
 * cientos por minuto se frena aquí.
 */
export const LIMITE_ESCRITURAS_POR_MINUTO = 30;
export const frenoEscritura = new Freno(LIMITE_ESCRITURAS_POR_MINUTO, 60_000);

export const hashToken = (t: string) => createHash('sha256').update(t).digest('hex');

export type Creador = {
	nombre: string;
	correo: string;
	oid?: string;
	soporte?: boolean;
	emergencia?: boolean;
	roles: string[];
};

export type ResultadoCrear = { ok: true; token: string; id: string } | { ok: false; error: string };

/* Lectura siempre; proponer, escribir, probar y desplegar, solo si quien lo crea lo marca. */
const alcanceDe = (d: {
	proponer?: boolean;
	escribir?: boolean;
	probar?: boolean;
	desplegar?: boolean;
}): Alcance[] => [
	'read',
	...(d.proponer ? (['propose'] as const) : []),
	...(d.escribir ? (['write'] as const) : []),
	...(d.probar && !d.escribir ? (['test'] as const) : []),
	...(d.desplegar ? (['deploy'] as const) : [])
];

/* Lo que se exige a quien crea un token o una cuenta de servicio. Devuelve el error, si lo hay. */
export function noPuedeCrear(u: Creador, que: string): string | null {
	if (!puede(u.roles, 'ajustes')) return `Only administrators can create ${que}.`;
	/*
	 * Sin identidad estable no hay a quién atar el token: el usuario de desarrollo
	 * no la tiene, y las entradas de emergencia y de soporte acaban solas, así que
	 * un token suyo duraría más que el acceso que lo creó.
	 */
	if (!u.oid || u.emergencia || u.soporte || u.oid.startsWith('emergencia:'))
		return `Sign in with your own account to create ${que}: emergency, support and development sessions cannot.`;
	return null;
}

const nuevoSecreto = () => PREFIJO + randomBytes(32).toString('base64url');
const prefijoDe = (token: string) => token.slice(0, PREFIJO.length + 6);

type DatosToken = {
	nombre: string;
	/* Siempre caduca, también el de un creador local (auditoría 2026-11-26, ZC-5). */
	caducaDias: number;
	proponer?: boolean;
	escribir?: boolean;
	/* Solo probar trampas (alcance «test»); sin efecto si ya lleva «write». */
	probar?: boolean;
	/* Desplegar sin aprobación: solo en un token personal, y con caducidad. */
	desplegar?: boolean;
	/* Solo estas herramientas, dentro de su alcance (herramientas.ts); null o sin poner: todas. */
	herramientas?: string[] | null;
};

/*
 * Las reglas de crearToken sin crear nada: quién puede, el nombre, la caducidad y el
 * tope de tokens activos. Devuelve el error, si lo hay. Lo usa también la app móvil
 * (movil.ts) antes de enseñar un código de emparejar, para no enseñar uno que luego
 * no se podría canjear; el canje las vuelve a pasar todas (crearToken).
 */
export async function comprobarCrearToken(
	u: Creador,
	datos: DatosToken,
	ahora = new Date()
): Promise<string | null> {
	const no = noPuedeCrear(u, 'API tokens');
	if (no || !u.oid) return no ?? 'Sign in first.';
	const nombre = datos.nombre.trim();
	if (!nombre || nombre.length > MAX_NOMBRE)
		return `Give the token a name (up to ${MAX_NOMBRE} characters).`;
	if (!(CADUCIDADES_DIAS as readonly number[]).includes(datos.caducaDias))
		return 'Choose one of the expiry options.';
	if (!esCreadorLocal(u.oid) && datos.caducaDias > CADUCIDAD_MAX_ENTRA_DIAS)
		return `Tokens created with a Microsoft Entra account must expire within ${CADUCIDAD_MAX_ENTRA_DIAS} days.`;
	if (datos.desplegar && datos.caducaDias > CADUCIDAD_MAX_DESPLEGAR_DIAS)
		return `A token that deploys without approval must expire within ${CADUCIDAD_MAX_DESPLEGAR_DIAS} days.`;
	const activos = await db
		.select({ id: s.tokensApi.id })
		.from(s.tokensApi)
		.where(
			and(
				eq(s.tokensApi.creadorOid, u.oid),
				eq(s.tokensApi.tipo, 'personal'),
				isNull(s.tokensApi.revocado),
				or(isNull(s.tokensApi.caduca), gt(s.tokensApi.caduca, ahora))
			)
		);
	if (activos.length >= MAX_TOKENS_ACTIVOS)
		return `You already have ${MAX_TOKENS_ACTIVOS} active tokens. Revoke one you no longer use first.`;
	return null;
}

export async function crearToken(
	u: Creador,
	datos: DatosToken,
	ahora = new Date()
): Promise<ResultadoCrear> {
	const alcance = alcanceDe(datos);
	const error = await comprobarCrearToken(u, datos, ahora);
	if (error || !u.oid) return { ok: false, error: error ?? 'Sign in first.' };
	const hs = leerHerramientas(datos.herramientas ?? null, alcance);
	if (!hs.ok) return hs;
	const nombre = datos.nombre.trim();
	const token = nuevoSecreto();
	const caduca = new Date(ahora.getTime() + datos.caducaDias * 86_400_000);
	const [f] = await db
		.insert(s.tokensApi)
		.values({
			nombre,
			hash: hashToken(token),
			prefijo: prefijoDe(token),
			alcance,
			herramientas: hs.herramientas,
			creadorOid: u.oid,
			creadorNombre: u.nombre,
			creadorCorreo: u.correo,
			creado: ahora,
			caduca
		})
		.returning({ id: s.tokensApi.id });
	/* El token no va a la auditoría: solo su id y su nombre. */
	await auditar(u.correo, 'API token created', {
		id: f.id,
		nombre,
		alcance,
		herramientas: hs.herramientas,
		caduca: caduca.toISOString()
	});
	return { ok: true, token, id: f.id };
}

/*
 * Las redes de una cuenta de servicio, del texto del formulario (una por línea,
 * o separadas por comas o espacios): IP o CIDR, normalizadas como las del
 * acceso a la consola (entradaValida: nada de /0). Vacío: desde cualquiera.
 */
export function leerRedes(
	texto: string
): { ok: true; redes: string[] } | { ok: false; error: string } {
	const partes = texto
		.split(/[\s,]+/)
		.map((x) => x.trim())
		.filter(Boolean);
	if (partes.length > MAX_REDES)
		return { ok: false, error: `Up to ${MAX_REDES} addresses or networks.` };
	const redes: string[] = [];
	for (const p of partes) {
		const r = entradaValida(p);
		if (!r)
			return {
				ok: false,
				error: `"${p.slice(0, 60)}" is not a valid IP address or CIDR network (0.0.0.0/0 is not allowed).`
			};
		if (!redes.includes(r)) redes.push(r);
	}
	return { ok: true, redes };
}

/*
 * Una cuenta de servicio: la crea un administrador con su propia cuenta, y
 * depende de él hasta que otro la rote. Caduca siempre (30 o 90 días).
 */
export async function crearCuentaServicio(
	u: Creador,
	datos: {
		nombre: string;
		caducaDias: number;
		proponer?: boolean;
		escribir?: boolean;
		probar?: boolean;
		redes?: string;
		herramientas?: string[] | null;
	},
	ahora = new Date()
): Promise<ResultadoCrear> {
	const alcance = alcanceDe(datos);
	const no = noPuedeCrear(u, 'service accounts');
	if (no || !u.oid) return { ok: false, error: no ?? 'Sign in first.' };
	const hs = leerHerramientas(datos.herramientas ?? null, alcance);
	if (!hs.ok) return hs;
	const nombre = datos.nombre.trim();
	if (!nombre || nombre.length > MAX_NOMBRE)
		return {
			ok: false,
			error: `Give the service account a name (up to ${MAX_NOMBRE} characters).`
		};
	if (!(CADUCIDADES_SERVICIO_DIAS as readonly number[]).includes(datos.caducaDias))
		return {
			ok: false,
			error: 'Service accounts must expire within 90 days: choose one of the expiry options.'
		};
	const r = leerRedes(datos.redes ?? '');
	if (!r.ok) return r;
	/* Una cuenta que escribe no tiene a nadie detrás en cada petición: solo vale desde las redes que se le dan. */
	if (alcance.includes('write') && !r.redes.length) return { ok: false, error: SIN_REDES_ESCRIBE };
	const activas = await db
		.select({ id: s.tokensApi.id, nombre: s.tokensApi.nombre })
		.from(s.tokensApi)
		.where(
			and(
				eq(s.tokensApi.tipo, 'servicio'),
				isNull(s.tokensApi.revocado),
				gt(s.tokensApi.caduca, ahora)
			)
		);
	if (activas.length >= MAX_CUENTAS_SERVICIO)
		return {
			ok: false,
			error: `This node already has ${MAX_CUENTAS_SERVICIO} active service accounts. Revoke one you no longer use first.`
		};
	/* El nombre es lo que se ve en la auditoría: dos activas con el mismo no se distinguirían. */
	if (activas.some((a) => a.nombre.toLowerCase() === nombre.toLowerCase()))
		return { ok: false, error: 'There is already an active service account with that name.' };
	const token = nuevoSecreto();
	const caduca = new Date(ahora.getTime() + datos.caducaDias * 86_400_000);
	const [f] = await db
		.insert(s.tokensApi)
		.values({
			nombre,
			tipo: 'servicio',
			hash: huellaServicio(token),
			prefijo: prefijoDe(token),
			alcance,
			herramientas: hs.herramientas,
			redes: r.redes.length ? r.redes : null,
			creadorOid: u.oid,
			creadorNombre: u.nombre,
			creadorCorreo: u.correo,
			creado: ahora,
			caduca
		})
		.returning({ id: s.tokensApi.id });
	/* A la auditoría con clase auditoria.token-api: les llega a los administradores por sus salidas. */
	await auditar(u.correo, 'API service account created', {
		id: f.id,
		nombre,
		alcance,
		herramientas: hs.herramientas,
		redes: r.redes,
		caduca: caduca.toISOString(),
		propietario: u.correo
	});
	return { ok: true, token, id: f.id };
}

/*
 * Rota una cuenta de servicio: secreto nuevo, que se enseña una vez. El de
 * antes deja de valer ya (0, lo normal: si se rota es porque algo pasa) o vale
 * aún 24 horas si se elige, para cambiarlo en el SIEM sin cortar. Una segunda
 * rotación dentro del plazo deja sin valor al más antiguo: solo hay un secreto
 * anterior. La caducidad no cambia: rotar no alarga la vida de la cuenta. Quien
 * la rota pasa a ser su propietario. Dos rotaciones a la vez: solo gana una (la
 * escritura exige la huella que se leyó); la otra recibe un error.
 */
export async function rotarCuentaServicio(
	u: Creador,
	id: string,
	graciaHoras: number,
	ahora = new Date()
): Promise<ResultadoCrear> {
	const no = noPuedeCrear(u, 'or rotate service accounts');
	if (no || !u.oid) return { ok: false, error: no ?? 'Sign in first.' };
	const quien = u.correo;
	if (!/^[0-9a-f-]{36}$/.test(id))
		return { ok: false, error: 'That service account does not exist.' };
	if (!(GRACIAS_ROTAR_HORAS as readonly number[]).includes(graciaHoras))
		return { ok: false, error: 'Choose how long the old secret keeps working.' };
	const [t] = await db
		.select()
		.from(s.tokensApi)
		.where(and(eq(s.tokensApi.id, id), eq(s.tokensApi.tipo, 'servicio')));
	if (!t || t.revocado || (t.caduca && t.caduca <= ahora))
		return {
			ok: false,
			error: 'That service account does not exist, was revoked or has expired.'
		};
	const token = nuevoSecreto();
	const hasta = graciaHoras ? new Date(ahora.getTime() + graciaHoras * 3_600_000) : null;
	const [hecha] = await db
		.update(s.tokensApi)
		.set({
			hash: huellaServicio(token),
			prefijo: prefijoDe(token),
			anteriorHash: hasta ? t.hash : null,
			anteriorHasta: hasta,
			rotado: ahora,
			rotadoPor: quien,
			propietarioOid: u.oid,
			propietarioNombre: u.nombre,
			propietarioCorreo: u.correo
		})
		.where(and(eq(s.tokensApi.id, id), eq(s.tokensApi.hash, t.hash), isNull(s.tokensApi.revocado)))
		.returning({ id: s.tokensApi.id });
	if (!hecha)
		return {
			ok: false,
			error:
				'Someone else rotated or revoked this service account at the same time. Check the list.'
		};
	await auditar(quien, 'API service account rotated', {
		id,
		nombre: t.nombre,
		anteriorValeHasta: hasta?.toISOString() ?? null,
		propietarioAntes: t.propietarioCorreo ?? t.creadorCorreo,
		propietario: u.correo
	});
	return { ok: true, token, id };
}

/*
 * Emergencia: todo acceso por la API deja de valer ya, tokens personales y
 * cuentas de servicio, y lo que tenían pendiente de aprobar se rechaza.
 */
export async function revocarTodo(quien: string, ahora = new Date()): Promise<number> {
	const filas = await db
		.update(s.tokensApi)
		.set({ revocado: ahora, revocadoPor: quien, anteriorHash: null, anteriorHasta: null })
		.where(isNull(s.tokensApi.revocado))
		.returning({ id: s.tokensApi.id, tipo: s.tokensApi.tipo });
	/* Los móviles emparejados se desemparejan con su token (movil.ts). */
	const moviles = filas.length
		? await db
				.delete(s.dispositivosMovil)
				.where(
					inArray(
						s.dispositivosMovil.tokenId,
						filas.map((f) => f.id)
					)
				)
				.returning({ id: s.dispositivosMovil.id, pushToken: s.dispositivosMovil.pushToken })
		: [];
	/* Y la central deja de aceptar avisos para ellos (push-central.ts). */
	if (moviles.length) soltarDeCentral(moviles.map((m) => m.pushToken));
	/* Un código de emparejar aún sin canjear ya no crea nada (movil.ts). */
	await db
		.update(s.codigosMovil)
		.set({ caduca: ahora })
		.where(and(isNull(s.codigosMovil.canjeado), gt(s.codigosMovil.caduca, ahora)));
	/* Las fuentes de IOC también son acceso por API: se cortan con lo demás. */
	const fuentes = await db
		.update(s.fuentesIoc)
		.set({ estado: 'revocada', revocado: ahora, revocadoPor: quien })
		.where(isNull(s.fuentesIoc.revocado))
		.returning({ id: s.fuentesIoc.id });
	await auditar(quien, 'All API access revoked', {
		tokens: filas.filter((f) => f.tipo === 'personal').length,
		fuentesIoc: fuentes.length,
		cuentasServicio: filas.filter((f) => f.tipo === 'servicio').length,
		dispositivosMovil: moviles.length
	});
	await rechazarPeticionesDe(
		quien,
		filas.map((f) => f.id),
		'all API access revoked',
		ahora
	);
	return filas.length;
}

export async function listarTokens() {
	return db
		.select({
			id: s.tokensApi.id,
			nombre: s.tokensApi.nombre,
			prefijo: s.tokensApi.prefijo,
			alcance: s.tokensApi.alcance,
			herramientas: s.tokensApi.herramientas,
			creadorOid: s.tokensApi.creadorOid,
			creadorNombre: s.tokensApi.creadorNombre,
			creadorCorreo: s.tokensApi.creadorCorreo,
			creado: s.tokensApi.creado,
			caduca: s.tokensApi.caduca,
			ultimoUso: s.tokensApi.ultimoUso,
			revocado: s.tokensApi.revocado,
			revocadoPor: s.tokensApi.revocadoPor,
			tipo: s.tokensApi.tipo,
			redes: s.tokensApi.redes,
			ultimaIp: s.tokensApi.ultimaIp,
			rotado: s.tokensApi.rotado,
			rotadoPor: s.tokensApi.rotadoPor,
			anteriorHasta: s.tokensApi.anteriorHasta,
			propietarioNombre: s.tokensApi.propietarioNombre,
			propietarioCorreo: s.tokensApi.propietarioCorreo
		})
		.from(s.tokensApi)
		.orderBy(desc(s.tokensApi.creado));
}

/* Cualquier administrador revoca cualquier token: quien se va no se lleva el suyo. */
export async function revocarToken(quien: string, id: string, ahora = new Date()) {
	if (!/^[0-9a-f-]{36}$/.test(id)) return false;
	const [f] = await db
		.update(s.tokensApi)
		.set({ revocado: ahora, revocadoPor: quien, anteriorHash: null, anteriorHasta: null })
		.where(and(eq(s.tokensApi.id, id), isNull(s.tokensApi.revocado)))
		.returning({ nombre: s.tokensApi.nombre, tipo: s.tokensApi.tipo });
	if (!f) return false;
	/* Revocar el token de un móvil lo desempareja: sus dispositivos dejan de recibir push (movil.ts). */
	const moviles = await db
		.delete(s.dispositivosMovil)
		.where(eq(s.dispositivosMovil.tokenId, id))
		.returning({ id: s.dispositivosMovil.id, pushToken: s.dispositivosMovil.pushToken });
	if (moviles.length) soltarDeCentral(moviles.map((m) => m.pushToken));
	await auditar(
		quien,
		f.tipo === 'servicio' ? 'API service account revoked' : 'API token revoked',
		{ id, nombre: f.nombre, ...(moviles.length ? { dispositivosMovil: moviles.length } : {}) }
	);
	await rechazarPeticionesDe(quien, [id], 'token revoked', ahora);
	return true;
}

/*
 * Lo que tenían pendiente unos tokens que dejan de valer se rechaza, cada
 * petición con su línea: un token revocado puede ser uno que se escapó. La
 * misma consulta vive en auth/local.ts (revocarTokensApiDe), que no puede
 * importar esta carpeta porque Community no la lleva.
 */
export async function rechazarPeticionesDe(
	quien: string,
	tokens: string[],
	motivo: string,
	ahora = new Date()
) {
	if (!tokens.length) return 0;
	const filas = await db
		.update(s.peticionesApi)
		.set({ estado: 'rechazada', decidida: ahora, decididaPor: quien })
		.where(and(inArray(s.peticionesApi.tokenId, tokens), eq(s.peticionesApi.estado, 'pendiente')))
		.returning({ id: s.peticionesApi.id, tokenId: s.peticionesApi.tokenId });
	for (const p of filas)
		await auditar(quien, 'API deployment request rejected', {
			peticion: p.id,
			token: p.tokenId,
			motivo
		});
	return filas.length;
}

/*
 * Si quien creó el token sigue pudiendo crearlo hoy. Devuelve el motivo si no:
 * va a la auditoría, nunca al cliente (que solo ve «token no válido»). Solo
 * para tokens personales: una cuenta de servicio no depende de su creador.
 */
export async function creadorVigente(oid: string, ahora = new Date()): Promise<string | null> {
	/*
	 * Una cuenta desactivada en la revisión de accesos (a mano o por inactividad)
	 * no abre sesión, y tampoco puede usar los tokens que creó (auditoría
	 * 2026-11-26, ZC-1): si no, el token sobrevivía a la baja.
	 */
	const [acceso] = await db
		.select({ desactivada: s.usuariosAcceso.desactivada })
		.from(s.usuariosAcceso)
		.where(eq(s.usuariosAcceso.oid, oid));
	if (acceso?.desactivada) return 'creator account is deactivated';
	if (oid.startsWith('local:')) {
		if (!loginLocalHabilitado()) return 'local sign-in is disabled';
		const [u] = await db
			.select({ roles: s.usuariosLocales.roles })
			.from(s.usuariosLocales)
			.where(eq(s.usuariosLocales.id, oid.slice('local:'.length)));
		if (!u) return 'creator no longer exists';
		return puede(u.roles, 'ajustes') ? null : 'creator is no longer an administrator';
	}
	if (oid.startsWith('emergencia:')) return 'emergency identity';
	/* Entra: su última entrada en la consola, que trae los roles que le daba Entra entonces. */
	const [ultima] = await db
		.select({ roles: s.sesiones.roles, creada: s.sesiones.creada, soporte: s.sesiones.soporte })
		.from(s.sesiones)
		.where(and(eq(s.sesiones.oid, oid), eq(s.sesiones.soporte, false)))
		.orderBy(desc(s.sesiones.creada))
		.limit(1);
	if (!ultima) return 'creator has never signed in';
	if (ahora.getTime() - ultima.creada.getTime() > VIGENCIA_ENTRA_DIAS * 86_400_000)
		return `creator has not signed in for ${VIGENCIA_ENTRA_DIAS} days`;
	return puede(ultima.roles, 'ajustes') ? null : 'creator is no longer an administrator';
}

/*
 * La última entrada en la consola de quien creó un token, para la lista: un
 * usuario local, su último acceso; uno de Entra, su última sesión (sin soporte).
 */
export async function ultimaEntrada(oid: string): Promise<Date | null> {
	if (esCreadorLocal(oid)) {
		const [u] = await db
			.select({ cuando: s.usuariosLocales.ultimoAcceso })
			.from(s.usuariosLocales)
			.where(eq(s.usuariosLocales.id, oid.slice('local:'.length)));
		return u?.cuando ?? null;
	}
	const [f] = await db
		.select({ cuando: s.sesiones.creada })
		.from(s.sesiones)
		.where(and(eq(s.sesiones.oid, oid), eq(s.sesiones.soporte, false)))
		.orderBy(desc(s.sesiones.creada))
		.limit(1);
	return f?.cuando ?? null;
}

export type ContextoApi = {
	tokenId: string;
	nombre: string;
	alcance: string[];
	/* Las herramientas a las que llega dentro de su alcance (herramientas.ts); null: todas. */
	herramientas?: string[] | null;
	tipo: 'personal' | 'servicio';
	creadorOid: string;
	creadorNombre: string;
	creadorCorreo: string;
	/*
	 * Quién aparece en la auditoría de cada uso: un token personal por su nombre
	 * y quien lo creó; una cuenta de servicio, por su nombre (no es de nadie).
	 */
	quien: string;
	/*
	 * Quién figura en lo que se escribe (quién atendió, el autor de una nota, quién
	 * trió): «API: <nombre>» o «service account <nombre>». Lo ven las personas en
	 * la consola y en los avisos: nunca parece obra de alguien con sesión.
	 */
	autor: string;
};

/* Los nombres en la auditoría y en lo escrito, en un solo sitio. */
export const quienDe = (t: { tipo: string; nombre: string; creadorCorreo: string }) =>
	t.tipo === 'servicio'
		? `service account ${t.nombre}`
		: `API token ${t.nombre} (${t.creadorCorreo})`;
export const autorDe = (t: { tipo: string; nombre: string }) =>
	t.tipo === 'servicio' ? `service account ${t.nombre}` : `API: ${t.nombre}`;

export type FalloApi = {
	estado: 401 | 403 | 429;
	codigo: string;
	mensaje: string;
	reintentar?: number;
};

const TOKEN_NO_VALE: FalloApi = {
	estado: 401,
	codigo: 'invalid_token',
	mensaje: 'Missing, invalid, expired or revoked API token.'
};

/*
 * La fila del token: por su secreto de ahora o, tras rotar, por el anterior aún
 * en plazo. Un token personal lleva la huella sola; una cuenta de servicio, con
 * «svc:» delante. Una fila cuyo tipo no casa con su huella no vale.
 */
async function filaDe(token: string, ahora: Date) {
	const h = hashToken(token);
	const hs = PREFIJO_HUELLA_SERVICIO + h;
	const [f] = await db
		.select()
		.from(s.tokensApi)
		.where(inArray(s.tokensApi.hash, [h, hs]));
	if (f) return (f.tipo === 'servicio') === f.hash.startsWith(PREFIJO_HUELLA_SERVICIO) ? f : null;
	const [g] = await db
		.select()
		.from(s.tokensApi)
		.where(
			and(
				eq(s.tokensApi.anteriorHash, hs),
				eq(s.tokensApi.tipo, 'servicio'),
				gt(s.tokensApi.anteriorHasta, ahora)
			)
		);
	return g ?? null;
}

/*
 * Autentica una petición con `Authorization: Bearer <token>` y el alcance que
 * pide la ruta. Nunca con la cookie de sesión: la API no la mira. El cliente
 * solo sabe que el token no vale; el motivo exacto (revocado, caducado, su
 * creador ya no es administrador) queda en la auditoría. Una cuenta de
 * servicio usada desde fuera de sus redes recibe un 403 que lo dice (quien la
 * usa ya tiene el secreto: decirlo no regala nada y ayuda a configurarla), y
 * cuenta como fallo.
 */
export async function autenticar(
	request: Request,
	/* Uno de estos basta (la prueba de una trampa vale con «write» o con «test»). */
	alcance: Alcance | readonly Alcance[],
	ip: string | null,
	ahora = new Date()
): Promise<{ ok: true; ctx: ContextoApi } | { ok: false; fallo: FalloApi }> {
	const claveIp = ip ? `ip:${redDe(ip)}` : 'ip:sin-ip';
	const cabecera = request.headers.get('authorization') ?? '';
	const token = /^Bearer (\S+)$/.exec(cabecera)?.[1] ?? '';
	const fallar = async (
		motivo: string | null,
		t?: { id: string; nombre: string; tipo: string },
		fallo: FalloApi = TOKEN_NO_VALE
	) => {
		if (!frenoFallos.pasa(claveIp, ahora.getTime()))
			return {
				ok: false as const,
				fallo: {
					estado: 429 as const,
					codigo: 'rate_limited',
					mensaje: 'Too many requests with an invalid token. Wait a minute.',
					reintentar: 60
				}
			};
		/* Solo los tokens que existen dejan línea: un barrido con basura no llena la auditoría. */
		if (t && motivo)
			await auditar(
				t.tipo === 'servicio' ? `service account ${t.nombre}` : `API token ${t.nombre}`,
				'API request refused',
				{ token: t.id, motivo, ip }
			);
		return { ok: false as const, fallo };
	};
	if (!FORMATO.test(token)) return fallar(null);
	const f = await filaDe(token, ahora);
	if (!f) return fallar(null);
	if (f.revocado) return fallar('revoked', f);
	if (f.caduca && f.caduca <= ahora) return fallar('expired', f);
	if (f.tipo === 'servicio') {
		/* Sin caducidad no debería existir ninguna (crearCuentaServicio la exige): se rechaza. */
		if (!f.caduca) return fallar('service account without expiry', f);
		/*
		 * Segunda capa de C09: si su propietario está dado de baja en la revisión de
		 * accesos, no vale (la baja ya la revoca; esto cubre las de antes del arreglo).
		 */
		const [baja] = await db
			.select({ desactivada: s.usuariosAcceso.desactivada })
			.from(s.usuariosAcceso)
			.where(eq(s.usuariosAcceso.oid, f.propietarioOid ?? f.creadorOid));
		if (baja?.desactivada) return fallar('owner account is deactivated', f);
		if (f.redes?.length) {
			const desde = normalizarIp(ip);
			if (!desde || !contenidaEn(desde, f.redes))
				return fallar(`source address not allowed (${desde ?? 'unknown'})`, f, {
					estado: 403,
					codigo: 'address_not_allowed',
					mensaje: 'This service account cannot be used from this address.'
				});
		}
	} else {
		const motivo = await creadorVigente(f.creadorOid, ahora);
		if (motivo) return fallar(motivo, f);
	}
	/* El cupo se gasta ANTES del alcance: un token válido sin el alcance (de lectura contra rutas de escritura) no puede repetir sin tope la comprobación, que lee la base. */
	if (!frenoToken.pasa(f.id, ahora.getTime()))
		return {
			ok: false,
			fallo: {
				estado: 429,
				codigo: 'rate_limited',
				mensaje: `Rate limit reached (${LIMITE_POR_MINUTO} requests per minute per token).`,
				reintentar: 60
			}
		};
	/* Las de servicio con «write» y sin redes (las de antes de exigirlas) leen, pero no escriben. */
	const alcances =
		f.tipo === 'servicio' && !f.redes?.length ? f.alcance.filter((x) => x !== 'write') : f.alcance;
	const piden = typeof alcance === 'string' ? [alcance] : alcance;
	if (!piden.some((a) => alcances.includes(a)))
		return {
			ok: false,
			fallo: {
				estado: 403,
				codigo: 'insufficient_scope',
				mensaje:
					piden.includes('write') && f.alcance.includes('write') && !alcances.includes('write')
						? SIN_REDES_ESCRIBE
						: `This token lacks the ${piden.join(' or ')} scope.`
			}
		};
	await db
		.update(s.tokensApi)
		.set({ ultimoUso: ahora, ultimaIp: normalizarIp(ip) })
		.where(eq(s.tokensApi.id, f.id));
	return {
		ok: true,
		ctx: {
			tokenId: f.id,
			nombre: f.nombre,
			alcance: alcances,
			herramientas: f.herramientas ?? null,
			tipo: f.tipo,
			creadorOid: f.creadorOid,
			creadorNombre: f.creadorNombre,
			creadorCorreo: f.creadorCorreo,
			quien: quienDe(f),
			autor: autorDe(f)
		}
	};
}

/* Cada uso, a la auditoría: qué se pidió y con qué token, nunca el token. Agregado por minuto (uso-api.ts). */
export function auditarUso(
	ctx: ContextoApi,
	detalle: { via: 'api' | 'mcp'; recurso: string; estado: number; ip: string | null }
) {
	anotarUso(ctx, detalle);
}

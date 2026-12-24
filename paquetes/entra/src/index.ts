// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Entrada con Microsoft Entra ID, compartida por la consola y el panel
 * central: flujo de código de autorización con PKCE y el id_token verificado
 * (firma, emisor, audiencia, caducidad y nonce).
 *
 * Aquí no se decide quién puede entrar: eso lo decide cada aplicación con el
 * payload verificado que devuelve `canjear`.
 */
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';
import { huboMfa } from './oidc';

const AUTORIDAD = 'https://login.microsoftonline.com';
export const ALCANCES = 'openid profile email';
/*
 * Con `offline_access` Entra da además un token de renovación: el panel central lo
 * guarda (cifrado) para volver a preguntar cada hora qué roles tiene la persona
 * sin que tenga que volver a entrar (auditoría del 2026-11-14, §5).
 */
export const ALCANCES_RENOVABLES = 'openid profile email offline_access';

/*
 * `contextoAuth`: el id de un contexto de autenticación del acceso condicional
 * del tenant (c1…c99). Si está, se pide en la ida (parámetro `claims`) y Entra
 * solo devuelve el token tras cumplir la directiva de ese contexto, y lo dice
 * en la claim `acrs` (ver huboMfaEntra).
 */
export type Config = {
	tenant: string;
	clientId: string;
	secret: string;
	contextoAuth?: string | null;
};

/* c1 … c99: los ids que admite Entra para un contexto de autenticación. */
export const CONTEXTO_AUTH = /^c([1-9]|[1-9][0-9])$/;

const aleatorio = (n: number) =>
	Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString('base64url');
export const generarEstado = () => aleatorio(24);
export const generarVerificador = () => aleatorio(32);

async function reto(verificador: string) {
	const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verificador));
	return Buffer.from(d).toString('base64url');
}

export async function urlDeAutorizacion(
	c: Config,
	o: {
		redirectUri: string;
		estado: string;
		nonce: string;
		verificador: string;
		/*
		 * Para volver a pedir la contraseña y el segundo factor aunque haya sesión en
		 * Microsoft (las aprobaciones del panel): `login` + `maxAge` 0. `claims` pide al
		 * token un contexto de autenticación de Acceso condicional (`acrs`).
		 */
		reautenticar?: { claims?: string };
		/* Los alcances que se piden; de serie, ALCANCES. */
		alcances?: string;
	}
) {
	const p = new URLSearchParams({
		client_id: c.clientId,
		response_type: 'code',
		redirect_uri: o.redirectUri,
		response_mode: 'query',
		scope: o.alcances ?? ALCANCES,
		state: o.estado,
		nonce: o.nonce,
		code_challenge: await reto(o.verificador),
		code_challenge_method: 'S256',
		/* Que Microsoft pregunte siempre con qué cuenta: si no, salir no sirve de nada. */
		prompt: o.reautenticar ? 'login' : 'select_account'
	});
	if (c.contextoAuth && CONTEXTO_AUTH.test(c.contextoAuth))
		p.set(
			'claims',
			JSON.stringify({ id_token: { acrs: { essential: true, value: c.contextoAuth } } })
		);
	/* La reautenticación del control dual del panel: sus claims, si los trae, mandan. */
	if (o.reautenticar) {
		p.set('max_age', '0');
		if (o.reautenticar.claims) p.set('claims', o.reautenticar.claims);
	}
	return `${AUTORIDAD}/${c.tenant}/oauth2/v2.0/authorize?${p}`;
}

const jwks = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
function claves(tenant: string) {
	let j = jwks.get(tenant);
	if (!j) {
		j = createRemoteJWKSet(new URL(`${AUTORIDAD}/${tenant}/discovery/v2.0/keys`));
		jwks.set(tenant, j);
	}
	return j;
}

/* Lo que da el endpoint de tokens: el id_token verificado y, si se pidió, el de renovación. */
export type Tokens = { payload: JWTPayload; renovacion: string | null };

/*
 * El endpoint de tokens. Un rechazo de Entra (4xx con `error`) es definitivo para ese
 * código o esa renovación: `RechazoEntra`. Cualquier otra cosa (red, 5xx) es pasajera.
 */
export class RechazoEntra extends Error {
	constructor(
		readonly codigo: string,
		mensaje: string
	) {
		super(mensaje);
	}
}

async function pedirTokens(c: Config, cuerpo: Record<string, string>) {
	const r = await fetch(`${AUTORIDAD}/${c.tenant}/oauth2/v2.0/token`, {
		method: 'POST',
		headers: { 'content-type': 'application/x-www-form-urlencoded' },
		body: new URLSearchParams({ client_id: c.clientId, client_secret: c.secret, ...cuerpo })
	});
	const d = (await r.json().catch(() => ({}))) as {
		id_token?: string;
		refresh_token?: string;
		error?: string;
		error_description?: string;
	};
	if (r.status >= 400 && r.status < 500 && d.error)
		throw new RechazoEntra(
			d.error,
			`Entra rejected the request: ${d.error_description ?? d.error}`
		);
	if (!r.ok || !d.id_token)
		throw new Error(`Token endpoint failed: ${d.error_description ?? r.status}`);
	const { payload } = await jwtVerify(d.id_token, claves(c.tenant), {
		issuer: `${AUTORIDAD}/${c.tenant}/v2.0`,
		audience: c.clientId,
		/* Entra firma los id_token con RS256: no se acepta otro algoritmo. */
		algorithms: ['RS256'],
		clockTolerance: 60
	});
	return { payload, renovacion: d.refresh_token ?? null };
}

export async function canjearTokens(
	c: Config,
	o: {
		codigo: string;
		redirectUri: string;
		verificador: string;
		nonce: string;
		alcances?: string;
	}
): Promise<Tokens> {
	const t = await pedirTokens(c, {
		grant_type: 'authorization_code',
		code: o.codigo,
		redirect_uri: o.redirectUri,
		code_verifier: o.verificador,
		scope: o.alcances ?? ALCANCES
	});
	if (t.payload.nonce !== o.nonce) throw new Error('The token nonce does not match.');
	return t;
}

export async function canjear(
	c: Config,
	o: { codigo: string; redirectUri: string; verificador: string; nonce: string }
): Promise<JWTPayload> {
	return (await canjearTokens(c, o)).payload;
}

/*
 * Un id_token nuevo con el token de renovación, sin que la persona haga nada: con
 * los roles y el estado de la cuenta de AHORA. Si a la cuenta la han desactivado o
 * le han revocado las sesiones, Entra lo rechaza (RechazoEntra, `invalid_grant`).
 * El id_token de una renovación no lleva nonce. Entra puede dar un token de
 * renovación nuevo: hay que guardar ese.
 */
export async function renovar(
	c: Config,
	renovacion: string,
	alcances = ALCANCES_RENOVABLES
): Promise<Tokens> {
	const t = await pedirTokens(c, {
		grant_type: 'refresh_token',
		refresh_token: renovacion,
		scope: alcances
	});
	return { payload: t.payload, renovacion: t.renovacion ?? renovacion };
}

/*
 * ¿Dice el token de Entra que hubo MFA? O `amr` lo dice (RFC 8176: «mfa», o dos
 * tipos de factor; huboMfa de oidc.ts), o trae en `acrs` el contexto de
 * autenticación pedido, cuya directiva de acceso condicional exige MFA. La
 * claim `acrs` solo la pone Entra cuando se cumplió esa directiva.
 */
export function huboMfaEntra(p: JWTPayload, contextoAuth?: string | null): boolean {
	if (huboMfa(p)) return true;
	if (!contextoAuth) return false;
	const acrs = Array.isArray(p.acrs) ? p.acrs : typeof p.acrs === 'string' ? [p.acrs] : [];
	return acrs.includes(contextoAuth);
}

/* En un invitado, preferred_username es del tipo ana_empresa.com#EXT#@...: no sirve como correo. */
export function correoDe(p: JWTPayload): string | undefined {
	const c =
		(typeof p.email === 'string' && p.email) ||
		(typeof p.preferred_username === 'string' &&
			p.preferred_username.includes('@') &&
			!p.preferred_username.includes('#EXT#') &&
			p.preferred_username) ||
		undefined;
	return c?.toLowerCase();
}

export function urlDeCierre(c: Config, redirectUri: string) {
	return `${AUTORIDAD}/${c.tenant}/oauth2/v2.0/logout?post_logout_redirect_uri=${encodeURIComponent(redirectUri)}`;
}

/*
 * Solo rutas internas: nunca se redirige a un destino que venga de fuera.
 * Además del prefijo, no se admite ningún carácter de control, espacio ni barra
 * invertida en ningún sitio: el navegador quita tabuladores y saltos de línea al
 * resolver la URL, y «/\t/evil.example» pasaba el prefijo y acababa en otro
 * dominio. Y lo que queda se resuelve contra un origen cualquiera y tiene que
 * seguir en él; se devuelve ya normalizado.
 */
const ORIGEN_PRUEBA = 'http://volver.invalid';
export function volverSeguro(v: string | null): string {
	if (!v || !v.startsWith('/') || v.startsWith('//')) return '/';
	if (/[\u0000-\u0020\u007f-\u009f\\]/.test(v)) return '/';
	try {
		const u = new URL(v, ORIGEN_PRUEBA);
		if (u.origin !== ORIGEN_PRUEBA) return '/';
		/*
		 * Normalizada puede volver a empezar por «//»: «/..//evil.example» se queda en
		 * «//evil.example», que el navegador lee como otro dominio (auditoría del
		 * 2026-11-14).
		 */
		const ruta = u.pathname + u.search + u.hash;
		return ruta.startsWith('//') ? '/' : ruta;
	} catch {
		return '/';
	}
}

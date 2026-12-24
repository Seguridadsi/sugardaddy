// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que caduca en este nodo, todo junto, para Settings → Expiries (Kino, 2026-12-02). En las
 * dos ediciones: no depende de las salidas (Community no las tiene). Los avisos por las
 * salidas siguen en salidas/caducidades.ts, solo en Cloud.
 *
 *  - El certificado HTTPS de la consola (con la CA del nodo se renueva solo).
 *  - La raíz de la CA de los sensores remotos y el certificado de cliente de cada sensor.
 *  - El token del registro de imágenes: su fecha la dice el panel en el estado firmado
 *    (registroCaduca) y aquí se guarda; un nodo sin ese dato no lo enseña.
 *  - La licencia de Cloud (la renueva el panel) o la del registro gratuito de Community
 *    (se renueva sola cada pocas horas).
 *  - El secreto del Entra propio, si al guardarlo se dijo cuándo caduca.
 *  - El acceso de soporte, mientras está abierto.
 *
 * Solo fechas: ningún valor sale de aquí.
 */
import { X509Certificate } from 'node:crypto';
import { connect } from 'node:tls';
import { eq } from 'drizzle-orm';
import { env } from '#lib/server/entorno.ts';
import { estadoSensoresMtls, raizSensores } from './ca-sensores';
import { fechasLicencia } from './candado';
import { db, schema as s } from './db';
import { caducidadRegistro } from './caducidad-registro';
import { estadoRegistro } from './registro';

const DIA = 86_400_000;

export type Estado = 'caducado' | 'urgente' | 'pronto' | 'bien';

export type Caducidad = {
	clave: string;
	que: string;
	caduca: Date;
	/* Qué hacer, y qué deja de ir si caduca. */
	remedio: string;
	/* Se renueva sola (el nodo, el sensor o el panel): solo se vigila que lo haga. */
	renuevaSola: boolean;
	/* La página donde se ve o se arregla. */
	enlace?: string;
};

/* Caducado; urgente a 7 días o menos; pronto a 30 (a 14 si se renueva sola); bien. Pura. */
export function estado(c: Pick<Caducidad, 'caduca' | 'renuevaSola'>, ahora: number): Estado {
	const resta = c.caduca.getTime() - ahora;
	if (resta <= 0) return 'caducado';
	if (resta <= 7 * DIA) return 'urgente';
	return resta <= (c.renuevaSola ? 14 : 30) * DIA ? 'pronto' : 'bien';
}

export const diasQueFaltan = (c: Pick<Caducidad, 'caduca'>, ahora: number) =>
	Math.floor((c.caduca.getTime() - ahora) / DIA);

const fecha = (v: unknown): Date | null => {
	if (typeof v !== 'string' || !v.trim()) return null;
	const d = new Date(v);
	return Number.isNaN(d.getTime()) ? null : d;
};

export const tokenRegistro = (caduca: Date): Caducidad => ({
	clave: 'caducidad:registro',
	que: 'The image registry token of this node',
	caduca,
	renuevaSola: false,
	remedio:
		'Ask your provider for a new install line and run it on the node: once it expires, the node cannot download updates or new honeypots (what is running keeps working).'
});

/* ---------- certificados ---------- */

function nombreConsola(): string {
	try {
		return new URL(env.ORIGIN || env.CONSOLA_URL || '').hostname;
	} catch {
		return '';
	}
}

/* La fecha de fin del certificado que presenta Caddy, preguntándole como un navegador. */
export function finHttps(
	anfitrion = env.SD_HTTPS_INTERNO || 'https',
	nombre = nombreConsola()
): Promise<Date | null> {
	return new Promise((ok) => {
		const c = connect({
			host: anfitrion,
			port: 443,
			servername: nombre || undefined,
			rejectUnauthorized: false,
			timeout: 5000
		});
		const fin = (d: Date | null) => {
			c.destroy();
			ok(d);
		};
		c.once('secureConnect', () => fin(fecha(c.getPeerCertificate()?.valid_to)));
		c.once('timeout', () => fin(null));
		c.once('error', () => fin(null));
	});
}

export const finPem = (pem: string): Date | null => {
	try {
		return fecha(new X509Certificate(pem).validTo);
	} catch {
		return null;
	}
};

/* ---------- todo junto ---------- */

export type Fuentes = { https?: () => Promise<Date | null>; ahora?: number };

/*
 * Todas, de cerca a lejos. Una fuente que falla no tapa a las demás: sale en `fallos` y la
 * página lo dice (no poder leer no es «no caduca nada»).
 */
export async function caducidadesDelNodo({
	https = () => finHttps(),
	ahora = Date.now()
}: Fuentes = {}): Promise<{ lista: Caducidad[]; fallos: string[] }> {
	const lista: Caducidad[] = [];
	const fallos: string[] = [];
	const leer = async (nombre: string, f: () => Promise<void>) => {
		try {
			await f();
		} catch (e) {
			console.error(`[caducidades] ${nombre}:`, e instanceof Error ? e.message : e);
			fallos.push(nombre);
		}
	};

	await leer('console HTTPS certificate', async () => {
		const caduca = await https();
		if (caduca)
			lista.push({
				clave: 'caducidad:https',
				que: 'The console HTTPS certificate',
				caduca,
				renuevaSola: env.TLS_MODO !== 'ficheros',
				enlace: '/settings/certificate',
				remedio:
					env.TLS_MODO === 'ficheros'
						? 'Replace certs/certificado.pem and certs/clave.pem on the node with renewed ones and restart it: once expired, browsers and remote sensors stop trusting the console.'
						: 'The node renews it by itself with its own CA. If the date does not move, restart the node.'
			});
	});
	await leer('remote sensor CA', async () => {
		const raiz = await raizSensores();
		const caduca = raiz ? finPem(raiz) : null;
		if (caduca)
			lista.push({
				clave: 'caducidad:ca-sensores',
				que: 'The root of the remote sensor CA',
				caduca,
				renuevaSola: false,
				enlace: '/settings/sensor-certificates',
				remedio:
					'Once it expires, no remote sensor can renew its certificate: reinstall the remote sensors with new install lines before that date.'
			});
	});
	await leer('remote sensor certificates', async () => {
		for (const f of await estadoSensoresMtls(new Date(ahora))) {
			const caduca = fecha(f.hasta);
			if (!caduca) continue;
			lista.push({
				clave: `caducidad:sensor:${f.id}`,
				que: `The client certificate of remote sensor "${f.nombre}"`,
				caduca,
				renuevaSola: true,
				enlace: '/settings/sensor-certificates',
				remedio:
					'The sensor renews it by itself when it connects. If it does not, check that it reaches the console; once expired it needs a new install line.'
			});
		}
	});
	await leer('image registry token', async () => {
		if (!env.REGISTRO_TOKEN) return;
		const caduca = await caducidadRegistro();
		if (caduca) lista.push(tokenRegistro(caduca));
	});
	await leer('licence', async () => {
		const l = await fechasLicencia(ahora);
		const caduca = fecha(l?.caduca);
		if (caduca)
			lista.push({
				clave: 'caducidad:licencia',
				que: 'The Cloud licence of this node',
				caduca,
				renuevaSola: true,
				enlace: '/settings?tab=central',
				remedio: `Your provider renews it through Central. If it expires, you cannot add or change paid honeypots; the ones deployed keep working until ${l!.funcionaHasta.slice(0, 10)}.`
			});
	});
	await leer('free registration', async () => {
		const r = await estadoRegistro(ahora);
		const caduca = r.estado === 'vigente' || r.estado === 'caducada' ? fecha(r.caduca) : null;
		if (caduca)
			lista.push({
				clave: 'caducidad:registro-gratis',
				que: 'The free registration of this node',
				caduca,
				renuevaSola: true,
				enlace: '/settings#free-registration',
				remedio:
					'The console renews it by itself every few hours while it can reach the Internet. If it expires, the registration honeypots leave the plan; Cowrie and events keep working.'
			});
	});
	await leer('Microsoft sign-in secret', async () => {
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'entra_propio'));
		const v = f?.valor as { activo?: unknown; secretoCaduca?: unknown } | undefined;
		const caduca = v?.activo === true ? fecha(v.secretoCaduca) : null;
		if (caduca)
			lista.push({
				clave: 'caducidad:entra',
				que: 'The client secret of the Microsoft sign-in application',
				caduca,
				renuevaSola: false,
				enlace: '/settings?tab=access',
				remedio:
					'Create a new client secret for the application in Entra ID and save it in Settings with its new end date: once expired, nobody can sign in with Microsoft (local sign-in and emergency access still work).'
			});
	});
	await leer('support access', async () => {
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'soporte'));
		const v = f?.valor as { estado?: unknown; hasta?: unknown } | undefined;
		const caduca = v?.estado === 'abierto' ? fecha(v.hasta) : null;
		if (caduca && caduca.getTime() > ahora)
			lista.push({
				clave: 'caducidad:soporte',
				que: 'Support access',
				caduca,
				renuevaSola: false,
				enlace: '/settings?tab=recovery',
				remedio:
					'It closes by itself on that date. Renew it in Settings only if they still need it.'
			});
	});
	lista.sort((a, b) => a.caduca.getTime() - b.caduca.getTime());
	return { lista, fallos };
}

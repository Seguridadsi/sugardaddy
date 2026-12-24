// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las salidas HTTP(S) de la consola que abren su propia conexión (pedirHttps de
 * los avisos y conectores, el clon de una página y el webhook de eventos) detrás
 * del proxy de salida del nodo. Fase 1 de docs/diseno/salidas-por-proxy.md.
 *
 * El proxy es el del entorno de la consola, el mismo que ya usa fetch con
 * NODE_USE_ENV_PROXY: HTTPS_PROXY (o https_proxy) y, para http://, HTTP_PROXY,
 * con las excepciones de NO_PROXY. Los pone la instalación (proxy.sh, la
 * pantalla del appliance); no hay otro ajuste.
 *
 * Detrás del proxy el nombre lo resuelve él, y la consola ya no sabe a qué IP
 * llega la petición (§3). Lo que sí se comprueba antes de abrir el túnel:
 * motivoHost (nunca el propio nodo, sus servicios ni un literal prohibido) y una
 * resolución de mejor esfuerzo con el DNS propio. Si resuelve a una dirección
 * prohibida (metadatos de la nube, el propio nodo), no se abre. Si no resuelve
 * (un proxy corporativo con DNS interno que no sale), se confía en el proxy
 * (decisión 2 del §7, la recomendada). El rebinding entre las dos resoluciones
 * se cierra en la ACL del proxy, que debe negar las redes privadas y los
 * metadatos (§3.4): se avisa en Ajustes → Host.
 *
 * Quién decide si va por el proxy es solo rutaDe. El túnel lo abre abrirTunel,
 * no el agente de Node con proxyEnv: probado en Node 22.23, ese agente no hace
 * caso de la señal mientras espera la respuesta al CONNECT, y un proxy que no
 * contesta dejaba la petición colgada para siempre (y su socket abierto).
 * Con el túnel propio, además, la huella fijada se comprueba igual por el
 * proxy (la fase 2 del diseño).
 */
import type { RequestOptions } from 'node:http';
import { BlockList, connect as conectarTcp, isIP, type Socket } from 'node:net';
import { connect as conectarTls, type ConnectionOptions, type TLSSocket } from 'node:tls';
import { env } from '#lib/server/entorno.ts';
import {
	ErrorDestino,
	esPrivada,
	explicarError,
	resolver,
	sinCorchetes,
	type Direccion
} from './destino-red';

type Entorno = Record<string, string | undefined>;

/* El proxy de una salida http:// o https://, o null si no hay (o está mal escrito). */
export function urlProxy(seguro: boolean, e: Entorno = env): URL | null {
	const crudo = seguro
		? e.HTTPS_PROXY || e.https_proxy
		: e.HTTP_PROXY || e.http_proxy || e.HTTPS_PROXY || e.https_proxy;
	if (!crudo?.trim()) return null;
	try {
		const u = new URL(crudo.trim());
		return u.protocol === 'http:' || u.protocol === 'https:' ? u : null;
	} catch {
		return null;
	}
}

/* El proxy como host:puerto, sin usuario ni contraseña: lo único que se enseña. */
export const nombreProxy = (u: URL) =>
	`${u.hostname}:${u.port || (u.protocol === 'https:' ? '443' : '80')}`;

/*
 * Lo que enseña Ajustes → Host: a qué proxy sale la consola (sin usuario ni
 * contraseña) y qué no pasa por él (NO_PROXY, sin los nombres del propio nodo
 * que pone siempre la instalación). null sin proxy.
 */
const DEL_NODO = new Set([
	'localhost',
	'127.0.0.1',
	'::1',
	'consola',
	'postgres',
	'https',
	'sensor',
	'actualizador'
]);
export function proxyDeAjustes(
	e: Entorno = env
): { destino: string; excepciones: string[]; soloHttp: boolean } | null {
	/* Con solo HTTP_PROXY también se enseña: el clon de páginas http:// sale por él. */
	const seguro = urlProxy(true, e);
	const u = seguro ?? urlProxy(false, e);
	if (!u) return null;
	const excepciones = (e.NO_PROXY || e.no_proxy || '')
		.split(/[\s,;]+/)
		.filter((x) => x && !DEL_NODO.has(x.toLowerCase()))
		.slice(0, 50);
	return { destino: nombreProxy(u), excepciones, soloHttp: !seguro };
}

type Excepcion =
	{ todo: true } | { todo?: false; puerto?: number; nombre?: string; red?: BlockList };

/*
 * Una entrada de NO_PROXY: «*», un nombre (con o sin «.» o «*.» delante: vale
 * para él y sus subdominios), una IP o una red (10.0.0.0/8, fd00::/8), cada una
 * con su puerto si lo lleva (intranet.local:8443, [fd00::1]:443). Lo que no se
 * entiende se ignora: sin excepción, va por el proxy, que es lo que pidió.
 */
function entrada(crudo: string): Excepcion | null {
	let t = crudo.trim().toLowerCase();
	if (!t) return null;
	if (t === '*') return { todo: true };
	let puerto: number | undefined;
	const v6 = t.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
	if (v6) {
		t = v6[1];
		if (v6[2]) puerto = Number(v6[2]);
	} else {
		const p = t.match(/^([^:]+):(\d{1,5})$/);
		if (p) {
			t = p[1];
			puerto = Number(p[2]);
		}
	}
	if (puerto !== undefined && (puerto < 1 || puerto > 65535)) return null;
	const red = t.match(/^(.+)\/(\d{1,3})$/);
	const ip = red ? red[1] : t;
	const familia = isIP(ip);
	if (familia) {
		const bits = red ? Number(red[2]) : familia === 4 ? 32 : 128;
		if (bits > (familia === 4 ? 32 : 128)) return null;
		const lista = new BlockList();
		lista.addSubnet(ip, bits, familia === 4 ? 'ipv4' : 'ipv6');
		return { puerto, red: lista };
	}
	if (red) return null;
	const nombre = t.replace(/^\*?\./, '').replace(/\.$/, '');
	return /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(nombre) ? { puerto, nombre } : null;
}

export const excepciones = (e: Entorno = env): Excepcion[] =>
	(e.NO_PROXY || e.no_proxy || '')
		.split(/[\s,;]+/)
		.map(entrada)
		.filter((x): x is Excepcion => !!x);

/*
 * ¿Ese destino queda fuera del proxy por NO_PROXY? Una IP o una red casan con
 * el literal de la dirección o, si es un nombre, con lo que resolvió la consola
 * (todas sus direcciones dentro): «10.0.0.0/8» deja directa la intranet aunque
 * se escriba por nombre.
 */
export function exceptuado(
	servidor: string,
	puerto: number,
	dirs: Direccion[],
	e: Entorno = env
): boolean {
	const h = sinCorchetes(servidor).toLowerCase().replace(/\.$/, '');
	const ips = isIP(h) ? [h] : dirs.map((d) => d.address);
	return excepciones(e).some((x) => {
		if (x.todo) return true;
		if (x.puerto !== undefined && x.puerto !== puerto) return false;
		if (x.nombre) return !isIP(h) && (h === x.nombre || h.endsWith(`.${x.nombre}`));
		const red = x.red!;
		return ips.length > 0 && ips.every((ip) => red.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4'));
	});
}

/*
 * Fase 3 del diseño: al guardar o ver un destino interno que va por el proxy.
 * Con proxy y fuera de NO_PROXY, una IP privada o un nombre de la intranet sale
 * por el túnel, y el proxy corporativo no llega a la red del cliente (§3.1).
 * Pura y sin DNS: solo mira el literal (IP privada, nombre de una sola etiqueta
 * o con sufijo interno). Devuelve el aviso o null.
 */
const INTERNO = /(^[^.]+$)|\.(local|lan|internal|intranet|corp|home\.arpa)$/;

export function avisoDestinoInterno(
	configuracion: Record<string, unknown>,
	e: Entorno = env
): string | null {
	for (const k of ['url', 'endpoint']) {
		const v = configuracion[k];
		if (typeof v !== 'string' || !v.trim()) continue;
		let u: URL;
		try {
			u = new URL(v.trim());
		} catch {
			continue;
		}
		const https = u.protocol === 'https:';
		if (!https && u.protocol !== 'http:') continue;
		if (!urlProxy(https, e)) continue;
		const h = sinCorchetes(u.hostname).toLowerCase().replace(/\.$/, '');
		const interno = isIP(h) ? esPrivada(h) : INTERNO.test(h);
		if (!interno) continue;
		if (exceptuado(h, Number(u.port) || (https ? 443 : 80), [], e)) continue;
		return `${h} looks like an internal destination and is not in NO_PROXY, so it goes through the proxy, which usually cannot reach your internal network. Add it to NO_PROXY on the node if it fails.`;
	}
	return null;
}

export type Ruta = { dirs: Direccion[]; proxy: URL | null };

/*
 * Por dónde sale una petición a url (puerto, el efectivo) y a qué direcciones,
 * ya comprobadas. Sin proxy o con el destino en NO_PROXY, como siempre: dirs
 * resueltas y comprobadas, y se conecta a ellas. Por el proxy, dirs puede ir
 * vacía (no resolvió: lo resuelve el proxy).
 *
 * - sinCifrar (http:// del webhook de eventos): nunca por el proxy; lleva lo
 *   que probó el atacante y solo va a la red del cliente, directo.
 * - exigirDns e internasDirectas (el clon de una página): el nombre tiene que
 *   resolver aquí, porque de sus direcciones depende quién puede clonarla; y
 *   lo que está todo en la red del cliente va directo (el proxy corporativo no
 *   llega dentro, §3.1).
 */
export async function rutaDe(
	url: URL,
	puerto: number,
	o: { sinCifrar?: boolean; exigirDns?: boolean; internasDirectas?: boolean } = {},
	e: Entorno = env
): Promise<Ruta> {
	const proxy = o.sinCifrar ? null : urlProxy(url.protocol === 'https:', e);
	if (!proxy)
		return { dirs: await resolver(url.hostname, { sinCifrar: o.sinCifrar }), proxy: null };
	const dirs = await resolver(url.hostname, { mejorEsfuerzo: !o.exigirDns });
	const directa =
		exceptuado(url.hostname, puerto, dirs, e) ||
		(!!o.internasDirectas && dirs.length > 0 && dirs.every((d) => esPrivada(d.address)));
	if (!directa) return { dirs, proxy };
	/* Directa y sin resolver: que diga por qué no resuelve, como sin proxy. */
	return { dirs: dirs.length ? dirs : await resolver(url.hostname), proxy: null };
}

/*
 * Proxy-Authorization (Basic) con el usuario y la contraseña de la URL del
 * proxy, decodificados. Un «%» mal escrito da ErrorDestino (sin la contraseña):
 * se calcula antes de abrir ningún socket.
 */
export function autorizacionProxy(proxy: URL): string | null {
	if (!proxy.username && !proxy.password) return null;
	let u: string;
	try {
		u = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
	} catch {
		throw new ErrorDestino(
			`the user or password of the proxy ${nombreProxy(proxy)} is badly encoded: write a literal % as %25`
		);
	}
	return `Basic ${Buffer.from(u, 'utf8').toString('base64')}`;
}

/* Un servidor que se puede poner tal cual en la línea del CONNECT: un nombre o una IP. */
const NOMBRE_CONNECT = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.?$/;
/* Lo que se lee como mucho de la respuesta del proxy al CONNECT. */
const MAX_CABECERA = 16 * 1024;

/* Un fallo del túnel: el estado que dio el proxy, si dio alguno. */
export class ErrorTunel extends Error {
	readonly code = 'ERR_PROXY_TUNNEL';
	constructor(
		mensaje: string,
		readonly estado?: number
	) {
		super(mensaje);
	}
}

/*
 * Abre un túnel CONNECT al servidor y puerto por el proxy y lo entrega cuando
 * el proxy contesta 2xx; con cualquier otra cosa, o si salta la señal, lo
 * cierra. Antes de escribir nada se comprueba que el servidor es un nombre o
 * una IP (nada de saltos de línea, espacios ni «@» en la línea del CONNECT).
 */
export function abrirTunel(
	proxy: URL,
	servidor: string,
	puerto: number,
	senal: AbortSignal
): Promise<Socket | TLSSocket> {
	const h = sinCorchetes(servidor);
	const familia = isIP(h);
	if (!familia && !NOMBRE_CONNECT.test(h))
		return Promise.reject(new ErrorDestino(`"${servidor}" is not a valid server name`));
	if (!Number.isInteger(puerto) || puerto < 1 || puerto > 65535)
		return Promise.reject(new ErrorDestino(`${puerto} is not a valid port`));
	const destino = `${familia === 6 ? `[${h}]` : h}:${puerto}`;
	let auth: string | null;
	try {
		auth = autorizacionProxy(proxy);
	} catch (err) {
		return Promise.reject(err);
	}
	const host = sinCorchetes(proxy.hostname);
	const puertoProxy = Number(proxy.port || (proxy.protocol === 'https:' ? 443 : 80));
	return new Promise((resolve, reject) => {
		const s: Socket | TLSSocket =
			proxy.protocol === 'https:'
				? conectarTls({
						host,
						port: puertoProxy,
						...(isIP(host) ? {} : { servername: host }),
						minVersion: 'TLSv1.2'
					})
				: conectarTcp({ host, port: puertoProxy });
		let crudo = Buffer.alloc(0);
		let hecho = false;
		const acabar = (err: Error | null) => {
			if (hecho) return;
			hecho = true;
			senal.removeEventListener('abort', cortar);
			s.off('data', leer);
			if (err) {
				s.destroy();
				reject(err);
			} else resolve(s);
		};
		const cortar = () => acabar(senal.reason ?? new DOMException('cortado', 'AbortError'));
		const leer = (b: Buffer) => {
			crudo = Buffer.concat([crudo, b]);
			const fin = crudo.indexOf('\r\n\r\n');
			if (fin < 0) {
				if (crudo.length > MAX_CABECERA)
					acabar(new ErrorTunel('the proxy answer to CONNECT is too long'));
				return;
			}
			const linea = crudo
				.subarray(0, crudo.indexOf('\r\n'))
				.toString('latin1')
				.replace(/[^\x20-\x7e]/g, '')
				.slice(0, 120);
			const estado = Number(linea.match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})\b/)?.[1] ?? 0);
			if (estado < 200 || estado > 299)
				return acabar(
					new ErrorTunel(`tunnel to ${destino}: ${linea || 'no answer'}`, estado || undefined)
				);
			const sobra = crudo.subarray(fin + 4);
			acabar(null);
			if (sobra.length) s.unshift(sobra);
		};
		if (senal.aborted) return cortar();
		senal.addEventListener('abort', cortar, { once: true });
		s.on('data', leer);
		s.once('error', (err) => acabar(err));
		s.once('close', () => acabar(new ErrorTunel(`tunnel to ${destino}: the proxy closed it`)));
		s.write(
			`CONNECT ${destino} HTTP/1.1\r\nhost: ${destino}\r\n${auth ? `proxy-authorization: ${auth}\r\n` : ''}\r\n`
		);
	});
}

/*
 * La conexión de una petición https por el proxy: el túnel y, dentro, TLS de
 * extremo a extremo con las opciones de la petición (ca, minVersion,
 * rejectUnauthorized…). El certificado se comprueba contra el servidor (su
 * nombre o su IP), no contra el proxy.
 */
export function conexionPorProxy(
	proxy: URL,
	servidor: string,
	puerto: number,
	senal: AbortSignal,
	tls: ConnectionOptions = {}
): NonNullable<RequestOptions['createConnection']> {
	const h = sinCorchetes(servidor);
	return (_o, listo) => {
		abrirTunel(proxy, h, puerto, senal).then(
			(tunel) =>
				listo(
					null,
					conectarTls({
						...tls,
						socket: tunel,
						host: h,
						...(isIP(h) ? {} : { servername: h })
					})
				),
			(err) => listo(err, undefined as never)
		);
	};
}

/*
 * Una petición http:// por el proxy: se le pide a él la URL entera (sin
 * túnel), con su Proxy-Authorization. Con un proxy https:// (tls), la
 * petición va cifrada hasta el proxy, a su puerto 443 si no dice otro, y su
 * certificado se comprueba contra su nombre.
 */
export function peticionPorProxy(proxy: URL, url: URL) {
	const auth = autorizacionProxy(proxy);
	const host = sinCorchetes(proxy.hostname);
	const tls = proxy.protocol === 'https:';
	return {
		host,
		port: Number(proxy.port || (tls ? 443 : 80)),
		path: url.href,
		tls,
		...(tls && !isIP(host) ? { servername: host } : {}),
		cabeceras: auth ? { 'proxy-authorization': auth } : {}
	};
}

/*
 * Un fallo por el proxy en palabras del cliente: lo del túnel (407, 403, corte)
 * y lo de llegar al propio proxy, que de otro modo parecería del destino. Nunca
 * con la URL del proxy, que puede llevar la contraseña.
 */
export function explicarErrorProxy(err: unknown, destino: string, proxy: URL): string {
	if (err instanceof ErrorDestino) return err.message;
	const p = nombreProxy(proxy);
	const e = (err ?? {}) as NodeJS.ErrnoException;
	const c = e.code ?? '';
	const texto = String(e.message ?? '');
	if (c === 'ERR_PROXY_TUNNEL') {
		const estado = String(
			(err as { estado?: number }).estado ?? texto.match(/HTTP\/\d(?:\.\d)?\s+(\d{3})/)?.[1] ?? ''
		);
		if (estado === '407')
			return `the proxy ${p} asks for authentication (407): check the user and password of the proxy`;
		if (estado)
			return `the proxy ${p} refused the connection to ${destino} (${estado}): allow it on the proxy`;
		return `the proxy ${p} closed the connection before reaching ${destino}`;
	}
	if (c === 'ENOTFOUND' || c === 'EAI_AGAIN' || c === 'EAI_NONAME')
		return `the proxy ${p} cannot be found in DNS`;
	if (c === 'ECONNREFUSED') return `the proxy ${p} refuses the connection: is it running?`;
	if (c === 'EHOSTUNREACH' || c === 'ENETUNREACH') return `no route to the proxy ${p}`;
	if (c === 'ETIMEDOUT' && e.syscall === 'connect') return `the proxy ${p} is not responding`;
	return explicarError(err, destino).replace(/https?:\/\/[^\s]*@/g, '***@');
}

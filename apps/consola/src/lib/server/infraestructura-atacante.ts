// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La infraestructura que el atacante nos da sin querer (idea 7 de
 * docs/diseno/honey-artex.md): de todo lo que escribe en una trampa, los campos
 * con forma de credencial, endpoint, proxy, webhook o callback, el `destino` al
 * que intenta salir (dejar actuar, en web-vulnerable y Cowrie) y los dominios
 * de las pruebas a ciegas (interactsh, Burp Collaborator, canarytokens…).
 *
 * Se hace una vez, al recibir (sensor.ts), para todas las trampas: las que
 * mandan `base_url`, una clave de LLM o la URL de un MCP remoto no tienen que
 * hacer nada más que dejarlo en el detalle. Lo guardado va a la ficha del
 * atacante y del incidente y, como IOC dicho, a la respuesta por IOC.
 *
 * Las claves NUNCA se usan ni se guardan en claro aquí: solo su máscara y una
 * huella (para ver la misma clave en IPs distintas). El valor entero sigue
 * donde ya estaba, en la línea del evento. Puro: sin red ni base. Idea tomada
 * de `harvest()` de honey-artex (MIT, Eli Woodward); el código es nuestro.
 */
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { OOB } from '../quien-es-agentes';
import { mascara } from './credenciales-protegidas';

import type { ClaseInfra } from '../infraestructura-nombres';

export { NOMBRE_CLASE_INFRA, type ClaseInfra } from '../infraestructura-nombres';

export type Infra = {
	clase: ClaseInfra;
	/* De qué campo salió (`base_url`, `detalle.cuerpo.proxy`…), acotado. */
	campo: string;
	/* Lo que se enseña: la URL sin usuario, contraseña ni query, o la máscara de la clave. */
	valor: string;
	/* El host (nombre o IP, en minúsculas, sin puerto) si lo hay: lo que va a IOC y a la central. */
	host: string | null;
	/* Solo las credenciales: sha256 de la clave, 16 hex, para reconocerla en otra IP. */
	huella: string | null;
};

/* Topes: lo escribe el atacante. */
export const MAXIMO_INFRA = 40;
const MAXIMO_NODOS = 4000;
const MAXIMO_HONDO = 8;
const MAXIMO_VALOR = 300;
const MAXIMO_CAMPO = 80;
const MAXIMO_TEXTO_PARSEADO = 64 * 1024;

/* El nombre de un campo, sin mayúsculas ni separadores: «Base-URL» → «baseurl». */
const normal = (k: string) => k.toLowerCase().replace(/[^a-z0-9]/g, '');

/*
 * Nombres de campo, ya normalizados, por clase. Las contraseñas de login no van
 * aquí: ya las guarda y protege el contrato de credenciales de cada trampa. Ni
 * `token`, `secret` o `authorization` a secas: en muchas trampas son nuestros
 * cebos que vuelven (eso lo ven las marcas) o el blob de NTLM, no una clave suya.
 */
const CREDENCIAL = new Set([
	'apikey',
	'apitoken',
	'apisecret',
	'accesskey',
	'accesskeyid',
	'secretkey',
	'secretaccesskey',
	'clientsecret',
	'authtoken',
	'bearertoken',
	'xapikey',
	'openaiapikey',
	'anthropicapikey',
	'llmapikey',
	'githubtoken',
	'hftoken'
]);
const ENDPOINT = new Set([
	'baseurl',
	'apibase',
	'apibaseurl',
	'apiurl',
	'apiendpoint',
	'endpoint',
	'serverurl',
	'openaibaseurl',
	'openaiapibase',
	'anthropicbaseurl',
	'llmbaseurl',
	'mcpurl',
	'mcpremoteurl',
	'mcpserverurl',
	'remoteurl',
	'dsn',
	'databaseurl',
	'c2',
	'c2url',
	'relay',
	'relayurl'
]);
const PROXY = new Set([
	'proxy',
	'proxyurl',
	'httpproxy',
	'httpsproxy',
	'allproxy',
	'socksproxy',
	'socks5'
]);
const WEBHOOK = new Set([
	'webhook',
	'webhookurl',
	'hookurl',
	'notifyurl',
	'notificationurl',
	'slackwebhook',
	'discordwebhook'
]);
const CALLBACK = new Set([
	'callback',
	'callbackurl',
	'redirecturi',
	'redirecturl',
	'returnurl',
	'oobserver',
	'collaborator',
	'interactsh'
]);
const DESTINO = new Set(['destino']);

function claseDeCampo(k: string): ClaseInfra | null {
	const n = normal(k);
	if (DESTINO.has(n)) return 'destino';
	if (CREDENCIAL.has(n)) return 'credencial';
	if (ENDPOINT.has(n)) return 'endpoint';
	if (PROXY.has(n)) return 'proxy';
	if (WEBHOOK.has(n)) return 'webhook';
	if (CALLBACK.has(n)) return 'callback';
	return null;
}

/*
 * Campos que traen un cuerpo o una cabecera entera como texto (JSON o
 * formulario): se abren y se recorren también.
 */
const CUERPOS = new Set([
	'cuerpo',
	'body',
	'datos',
	'data',
	'payload',
	'formulario',
	'form',
	'json',
	'peticion',
	'request',
	'cabeceras',
	'headers',
	'args',
	'argumentos',
	'arguments',
	'params',
	'config',
	'settings'
]);

/* Los eventos con la clave del LLM del atacante en `password` (ajustes y prueba de conexión). */
const EVENTOS_LLM = /\.llm\.(?:settings|test)$/;

/* Las claves del detalle que escribe la propia trampa: no son del atacante. */
const DE_LA_TRAMPA = new Set(['motivo', 'herramienta_ia', 'agente_ia', 'grave']);

/* Más dominios de pruebas a ciegas y recolectores de peticiones que los de OOB. */
const OAST_MAS =
	/\b[\w.-]*\.(?:canarytokens\.(?:com|org|net)|requestbin\.(?:net|com)|webhook\.site|pipedream\.net|ceye\.io|xss\.ht|bxss\.me|dnslog\.link|dnslog\.pw|eyes\.sh|burpcollaborator\.(?:net|com)|oast\.(?:fun|pro|live|site|online|me))\b|\bwebhook\.site\b/gi;
const OOB_G = new RegExp(OOB.source, 'gi');

function sinControl(v: string): string {
	return v.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
}

/* Un host válido de verdad: un nombre con punto o una IP. Nada de rutas, «localhost» ni basura. */
function hostValido(h: string): string | null {
	let x = h.trim().toLowerCase().replace(/\.$/, '');
	if (x.startsWith('[') && x.endsWith(']')) x = x.slice(1, -1);
	if (!x || x.length > 253) return null;
	if (isIP(x)) return x;
	if (!/^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/.test(x))
		return null;
	return x;
}

/*
 * Una URL o un «host[:puerto]» tal como lo escribe alguien: lo que se enseña
 * (sin usuario, contraseña, query ni fragmento) y su host. Si la URL lleva una
 * clave dentro (usuario:clave@, ?api_key=), se devuelve aparte para guardarla
 * enmascarada.
 */
export function partirDireccion(
	v: string
): { valor: string; host: string | null; secreto: string | null } | null {
	const t = sinControl(v);
	if (!t || t.length > 4096) return null;
	/* /dev/tcp/host/puerto, el de las shells inversas de bash. */
	const dev = /^\/dev\/(?:tcp|udp)\/([^/\s]+)\/(\d{1,5})/.exec(t);
	if (dev) {
		const host = hostValido(dev[1]);
		return host ? { valor: `${host}:${dev[2]}`, host, secreto: null } : null;
	}
	const conEsquema = /^[a-z][a-z0-9+.-]{1,20}:\/\//i.test(t);
	if (conEsquema) {
		try {
			const u = new URL(t);
			const host = hostValido(u.hostname);
			if (!host) return null;
			let secreto: string | null = u.password ? decodeURIComponent(u.password) : null;
			for (const [k, x] of u.searchParams)
				if (!secreto && x && claseDeCampo(k) === 'credencial') secreto = x;
			const puerto = u.port ? `:${u.port}` : '';
			const ruta = u.pathname && u.pathname !== '/' ? u.pathname : '';
			return {
				valor: `${u.protocol}//${u.hostname}${puerto}${ruta}`.slice(0, MAXIMO_VALOR),
				host,
				secreto
			};
		} catch {
			return null;
		}
	}
	/* host, host:puerto, [v6]:puerto o una IPv6 sola. */
	if (isIP(t)) return { valor: t, host: t.toLowerCase(), secreto: null };
	const m = /^(\[[0-9a-f:.]+\]|[^\s:/@]+)(?::(\d{1,5}))?(\/\S*)?$/i.exec(t);
	if (!m) return null;
	const host = hostValido(m[1]);
	if (!host) return null;
	return { valor: `${host}${m[2] ? `:${m[2]}` : ''}`.slice(0, MAXIMO_VALOR), host, secreto: null };
}

export const huellaDe = (secreto: string) =>
	createHash('sha256').update(secreto, 'utf8').digest('hex').slice(0, 16);

/* Una cabecera Authorization: «Bearer sk-…» → la clave, sin el esquema. */
function sinEsquema(v: string): string {
	const m = /^(?:bearer|token|basic|apikey)\s+(.+)$/i.exec(v.trim());
	return (m ? m[1] : v).trim();
}

/* Un texto que parece JSON o formulario: abierto, o null. */
function abrirTexto(v: string): unknown {
	const t = v.trim();
	if (!t || t.length > MAXIMO_TEXTO_PARSEADO) return null;
	if (t.startsWith('{') || t.startsWith('[')) {
		try {
			return JSON.parse(t);
		} catch {
			return null;
		}
	}
	if (/^[\w.%-]+=[^&]*(?:&[\w.%-]+=[^&]*)*$/.test(t)) {
		try {
			return Object.fromEntries(new URLSearchParams(t));
		} catch {
			return null;
		}
	}
	return null;
}

/*
 * Todo lo que el atacante ha dejado en el detalle de un evento. Nunca falla:
 * con un detalle raro devuelve lo que haya podido sacar.
 */
export function recolectar(detalle: Record<string, unknown> | null | undefined): Infra[] {
	const salida: Infra[] = [];
	if (!detalle || typeof detalle !== 'object') return salida;
	const vistos = new Set<string>();
	let nodos = 0;

	const meter = (i: Infra) => {
		if (salida.length >= MAXIMO_INFRA) return;
		const clave = `${i.clase}\0${i.huella ?? i.valor}`;
		if (vistos.has(clave)) return;
		vistos.add(clave);
		salida.push({ ...i, campo: i.campo.slice(0, MAXIMO_CAMPO) });
	};

	const meterCredencial = (campo: string, crudo: string) => {
		const s = sinEsquema(sinControl(crudo));
		/* Muy corta, un marcador de posición o un booleano no es una clave. */
		if (
			s.length < 8 ||
			/^(?:true|false|null|none|undefined|changeme|x+|\*+|<[^>]*>|\$\{[^}]*\})$/i.test(s)
		)
			return;
		meter({ clase: 'credencial', campo, valor: mascara(s), host: null, huella: huellaDe(s) });
	};

	const meterDireccion = (clase: ClaseInfra, campo: string, crudo: string) => {
		const d = partirDireccion(crudo);
		if (!d) return;
		meter({ clase, campo, valor: d.valor, host: d.host, huella: null });
		if (d.secreto) meterCredencial(`${campo} (inside the URL)`, d.secreto);
	};

	const oast = (campo: string, texto: string) => {
		if (texto.length > MAXIMO_TEXTO_PARSEADO) texto = texto.slice(0, MAXIMO_TEXTO_PARSEADO);
		for (const re of [OOB_G, OAST_MAS]) {
			re.lastIndex = 0;
			for (const m of texto.matchAll(re)) {
				const host = hostValido(m[0]);
				if (host) meter({ clase: 'oast', campo, valor: host, host, huella: null });
				if (salida.length >= MAXIMO_INFRA) return;
			}
		}
	};

	const recorrer = (v: unknown, ruta: string, campo: string | null, hondo: number) => {
		if (++nodos > MAXIMO_NODOS || hondo > MAXIMO_HONDO || salida.length >= MAXIMO_INFRA) return;
		if (typeof v === 'string') {
			const clase = campo ? claseDeCampo(campo) : null;
			if (clase === 'credencial') meterCredencial(ruta, v);
			else if (clase) meterDireccion(clase, ruta, v);
			oast(ruta, v);
			/* Un cuerpo en texto (JSON o formulario): se abre. */
			if (campo && CUERPOS.has(normal(campo))) {
				const abierto = abrirTexto(v);
				if (abierto && typeof abierto === 'object') recorrer(abierto, ruta, null, hondo + 1);
			}
			return;
		}
		if (Array.isArray(v)) {
			for (const x of v) recorrer(x, ruta, campo, hondo + 1);
			return;
		}
		if (v && typeof v === 'object') {
			/* Las cabeceras como lista de pares {name, value}. */
			const o = v as Record<string, unknown>;
			if (typeof o.name === 'string' && typeof o.value === 'string' && Object.keys(o).length <= 3) {
				recorrer(o.value, `${ruta}.${o.name}`, o.name, hondo + 1);
				return;
			}
			for (const [k, x] of Object.entries(o)) recorrer(x, ruta ? `${ruta}.${k}` : k, k, hondo + 1);
		}
	};

	/*
	 * Los ajustes del modelo de las trampas de IA (`*.llm.settings`, `*.llm.test`, idea 2):
	 * la clave del LLM que pega el atacante va en `password`, que ya va cifrado en la línea
	 * guardada (CAMPOS_CREDENCIAL). Aquí entra como su clave, enmascarada y con huella.
	 */
	const eventid = typeof detalle.eventid === 'string' ? detalle.eventid : '';
	if (EVENTOS_LLM.test(eventid) && typeof detalle.password === 'string')
		meterCredencial('password', detalle.password);
	for (const [k, v] of Object.entries(detalle)) {
		if (DE_LA_TRAMPA.has(k)) continue;
		recorrer(v, k, k, 0);
	}
	return salida;
}

/* Lo que es un sitio al que apuntar (todo menos las claves): lo que va a IOC y a la central. */
export const esDireccion = (i: Pick<Infra, 'clase' | 'host'>) =>
	i.clase !== 'credencial' && !!i.host;

/*
 * La herramienta cebo (vaultctl, docs/diseno/herramienta-cebo.md): quien la
 * ejecuta avisa a la trampa desde su máquina, que suele ser otra (el sandbox del
 * agente). Esa IP es infraestructura del atacante que la descargó: la fila va
 * colgada de la IP de la descarga (`descarga_ip`), para que salga en su ficha.
 * Solo si las dos son IP válidas y distintas.
 */
export function ejecucionCebo(
	detalle: Record<string, unknown> | null | undefined,
	ip: string | null
): { ip: string; infra: Infra } | null {
	if (!detalle || !ip || !isIP(ip)) return null;
	const evento = typeof detalle.eventid === 'string' ? detalle.eventid : '';
	const descarga = typeof detalle.descarga_ip === 'string' ? detalle.descarga_ip.trim() : '';
	if (!evento.endsWith('.cebo.ejecuta') || !isIP(descarga) || descarga === ip) return null;
	return {
		ip: descarga,
		infra: { clase: 'ejecucion', campo: 'descarga_ip', valor: ip, host: ip, huella: null }
	};
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Inteligencia compartida entre clientes.
 *
 * Lo que sale de un nodo hacia el panel es lo mínimo para que otros clientes
 * se protejan, y nada que identifique al cliente ni a su gente:
 *
 * - solo IPs públicas: una IP privada no dice nada fuera de esa red y revela
 *   cómo es por dentro;
 * - solo con sesión TCP completa: un origen sin sesión puede estar falseado,
 *   y propagarlo sería dejar que un atacante elija a quién bloquean los demás;
 * - nunca lo que el cliente tiene en su lista blanca;
 * - sin usuarios, sin equipos, sin comandos, sin nombre del cliente.
 *
 * Y lo que baja es una lista firmada por el panel, con caducidad.
 */
import { isIP } from 'node:net';
import { createPrivateKey, sign } from 'node:crypto';
import { contenidaEn } from './rangos.ts';
import { motivoFirmas, type Firma } from './confianza.ts';
import { firmadoPorPanel } from './panel.ts';

export type IndicadorSubida = {
	valor: string;
	clase: 'ip';
	/* Qué tipo de trampa lo vio: ayuda a valorar, no identifica a nadie. */
	tipo: 'contenedor' | 'fichero' | 'token' | 'identidad';
	primeraVez: string;
	eventos: number;
	/*
	 * Qué módulos de trampa la vieron (cowrie, rdp…), para saber el servicio
	 * atacado. El módulo, nunca el nombre de la trampa: ese lo pone el cliente o
	 * sale de su dominio, y diría de quién es. Opcional: los nodos anteriores a
	 * la 0.26 no lo mandan.
	 */
	modulos?: string[];
	/*
	 * 'tcp': la IP completó la conexión con la trampa (el nodo solo sube esas). El panel solo
	 * cuenta para el umbral de propagación los avistamientos que lo dicen
	 * (docs/diseno/frenos-del-nodo.md). Opcional: los nodos anteriores no lo mandan, y sus
	 * avistamientos se guardan pero no propagan.
	 */
	conexion?: 'tcp';
	/*
	 * Qué agente de IA de ataque se reconoció en esa IP (ARTEX, CyberStrike…), con «?»
	 * cuando es pista y no prueba. Solo nombres de AGENTES_IA: nada de texto libre, ni
	 * lo que el atacante diga de sí mismo. Opcional: los nodos anteriores no lo mandan.
	 */
	agentes?: string[];
	/*
	 * Las técnicas de MITRE ATT&CK que se vieron en esa IP (T1110, T1046…), del mapeo de
	 * «Qué hacer ahora» (@sugardaddy/contrato/que-hacer-ahora): solo ids de ese vocabulario,
	 * que el panel vuelve a comprobar. Opcional: los nodos anteriores no lo mandan, y el
	 * panel deduce lo que puede de sus módulos.
	 */
	tecnicas?: string[];
	/*
	 * En qué país están los sensores que la vieron, con sus eventos y módulos: solo para el
	 * mapa público, que enseña dónde escucha la red. Lo calcula la consola con la IP desde la
	 * que le llega cada sensor remoto; esa IP no sale, solo el país. Lo de los sensores sin
	 * país (el local, los de red privada) no va aquí: el panel lo pone en el país desde el que
	 * llama la consola. Opcional: los nodos anteriores no lo mandan.
	 */
	sensores?: SensorDeIndicador[];
	/*
	 * La infraestructura que esa IP dejó en las trampas (idea 7 de docs/diseno/honey-artex.md):
	 * el host de su relé, proxy, webhook o callback, los dominios OAST de sus cargas y las IP
	 * públicas a las que intentó salir. Solo hosts (nombre o IP pública), nunca URL, rutas ni
	 * claves. Opcional: los nodos anteriores no lo mandan.
	 */
	infraestructura?: string[];
};

export const MAXIMO_INFRAESTRUCTURA = 10;
/* Los TLD de redes internas: un nombre así es de la red del cliente, no del atacante. */
const TLD_INTERNOS = new Set([
	'local',
	'lan',
	'internal',
	'intranet',
	'corp',
	'home',
	'localdomain',
	'private',
	'test',
	'example',
	'invalid',
	'localhost',
	'arpa'
]);
const NOMBRE_HOST =
	/^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+([a-z][a-z0-9-]{1,62})$/;

/* Los hosts de infraestructura que se aceptan: nombres con TLD público o IP públicas, sin repetir, como mucho 10. */
export function infraestructuraValida(x: unknown): string[] {
	if (!Array.isArray(x)) return [];
	const r = new Set<string>();
	for (const v of x) {
		if (typeof v !== 'string') continue;
		const h = v.trim().toLowerCase();
		if (isIP(h)) {
			if (esIpPublica(h)) r.add(h);
		} else {
			const m = NOMBRE_HOST.exec(h);
			if (m && !TLD_INTERNOS.has(m[1])) r.add(h);
		}
		if (r.size >= MAXIMO_INFRAESTRUCTURA) break;
	}
	return [...r].sort();
}

export type SensorDeIndicador = { pais: string; eventos: number; modulos?: string[] };

export const MAXIMO_PAISES_SENSOR = 20;
const PAIS = /^[A-Z]{2}$/;

/*
 * Los países de sensor que se aceptan: código ISO de dos letras, eventos enteros positivos,
 * sin repetir país (se suman) y como mucho 20. La suma no pasa de `total`, los eventos del
 * indicador: lo que sobra se recorta, para que nadie infle el mapa por aquí.
 */
export function sensoresValidos(x: unknown, total: number): SensorDeIndicador[] {
	if (!Array.isArray(x)) return [];
	const por = new Map<string, { eventos: number; modulos: Set<string> }>();
	for (const e of x) {
		if (!e || typeof e !== 'object') continue;
		const { pais, eventos, modulos } = e as Record<string, unknown>;
		if (typeof pais !== 'string' || !PAIS.test(pais)) continue;
		if (typeof eventos !== 'number' || !Number.isInteger(eventos) || eventos < 1) continue;
		const v = por.get(pais) ?? { eventos: 0, modulos: new Set<string>() };
		v.eventos += eventos;
		for (const m of modulosValidos(modulos)) v.modulos.add(m);
		por.set(pais, v);
	}
	let queda = Math.max(0, Math.floor(total));
	const r: SensorDeIndicador[] = [];
	for (const [pais, v] of [...por].sort(([a], [b]) => a.localeCompare(b))) {
		if (r.length >= MAXIMO_PAISES_SENSOR || queda < 1) break;
		const eventos = Math.min(v.eventos, queda);
		queda -= eventos;
		const modulos = modulosValidos([...v.modulos]);
		r.push({ pais, eventos, ...(modulos.length ? { modulos } : {}) });
	}
	return r;
}

/* El vocabulario cerrado de agentes que se comparten. Los rastreadores de IA (GPTBot…) no. */
export const AGENTES_IA = [
	'AI agent',
	'AI agent?',
	'ARTEX',
	'ARTEX?',
	'CyberStrike',
	'CyberStrike/RedAmon?',
	'CyberStrikeAI',
	/* La regla de Kaspersky (ficheros de los operadores) de quien-es-agentes.ts. */
	'CyberStrikeAI?',
	'PentestCode',
	'CyberStrike/PentestCode?',
	'PentAGI?',
	'HexStrike',
	'RedAmon',
	'CAI?',
	'Claude Code',
	'Gemini CLI',
	'DeepSeek Harness',
	/* Los de ThreatDefence agentic-attack-detections (quien-es-agentes.ts en la consola). */
	'AntiFox',
	'PentAGI',
	'Cairn',
	'Strix',
	'Hermes Agent',
	'Hermes Agent?',
	'Xalgorix',
	'Pentest Swarm',
	'Pentest Swarm?',
	'Agent Zero?',
	/* Los del informe de GitGuardian (quien-es-agentes.ts en la consola). */
	'Cybermes',
	'FORANG',
	'ycode',
	'cyber-harness',
	'T3MP3ST',
	'Pensar Apex',
	'LuaN1aoAgent',
	'AIRecon?',
	'Incalmo',
	'virga',
	/* Los que ThreatDefence ve con la consola abierta (listas-agentes.ts). */
	'AutoCVE',
	'Vulnerator AI',
	'Decepticon',
	'AIDA',
	'BugTraceAI',
	'Chufeng Agent Core',
	'Z3r0',
	'AIRecon',
	'open-kritt',
	'pentest-copilot',
	'pentest-harness',
	'REDCELL',
	'Vigilo',
	'WormXGPT',
	/*
	 * Los del 2026-12-08: agentes con la consola abierta en internet (listas-agentes.ts) y
	 * rastros que dejan en las peticiones (quien-es-agentes.ts en la consola).
	 */
	'Viper',
	'DeepAudit',
	'VulnClaw',
	'StrikeAgent AtkBrain-Flash',
	'Muteki',
	'sapper-v2',
	'AgenticPentest',
	'NeuroSploit',
	'NyxStrike',
	'Deep Eye',
	'Clearwing',
	'Blitz Strike',
	'Zen-AI-Pentest',
	'numasec',
	'HunterX',
	'hackingBuddyGPT',
	'ARACNE',
	'Shannon',
	'pentest-ai',
	'LazyOwn',
	'AutoRedTeam-Orchestrator',
	'Agentic Bug Hunter',
	'HannibalBB',
	'Jiutouniao',
	'ARIA-X',
	'RAPTOR',
	'ZimZilla',
	'RedStrike AI',
	'Cyber-AutoAgent-ng',
	'KaliGPT',
	'WebKiller',
	/*
	 * Los demás frameworks de iocs/indicators.csv de ThreatDefence (b82d006, 2026-12-10), con el
	 * nombre de NOMBRES_FRAMEWORK (listas-agentes.ts): sus firmas y sus informes los nombran.
	 */
	'Ares',
	'ARTEMIS',
	'AutoPentester',
	'AutoPT',
	'BreachWeave',
	'Burp AI Agent',
	'CAI',
	'Cain',
	'CHYing-agent',
	'CLPZ',
	'Cochise',
	'CTF Agent',
	'Cyber-AutoAgent',
	'DarkMoon',
	'Deadend CLI',
	'exploit_agent',
	'PentestAgent (GH05TCREW)',
	'Guardian',
	'H-Pentest',
	'HackSynth',
	'Hexstrike-redteam',
	'MCP Kali Server',
	'Mitsu',
	'Nebula',
	'OpenHack',
	'Pentest Agent Suite',
	'PentestAgent',
	'PentesterFlow',
	'PentestGPT',
	'Offensive prompt packs',
	'RedAI',
	'Sage (Mythic)',
	'VulnBot',
	'0security',
	/* Las mismas con «?»: lo de confianza media de sus firmas nombra una pista, no una prueba. */
	'0security?',
	'ARIA-X?',
	'ARTEMIS?',
	'Agentic Bug Hunter?',
	'Ares?',
	'AutoPT?',
	'AutoPentester?',
	'Blitz Strike?',
	'BreachWeave?',
	'Burp AI Agent?',
	'CHYing-agent?',
	'CLPZ?',
	'Cain?',
	'Clearwing?',
	'Cochise?',
	'Cyber-AutoAgent?',
	'Cybermes?',
	'DarkMoon?',
	'Deadend CLI?',
	'Decepticon?',
	'Guardian?',
	'H-Pentest?',
	'HexStrike?',
	'Hexstrike-redteam?',
	'KaliGPT?',
	'LazyOwn?',
	'Mitsu?',
	'Nebula?',
	'NeuroSploit?',
	'NyxStrike?',
	'Offensive prompt packs?',
	'OpenHack?',
	'Pensar Apex?',
	'Pentest Agent Suite?',
	'PentestCode?',
	'PentestGPT?',
	'PentesterFlow?',
	'RAPTOR?',
	'RedAI?',
	'RedAmon?',
	'Sage (Mythic)?',
	'Shannon?',
	'Strix?',
	'Vigilo?',
	'VulnBot?',
	'Xalgorix?',
	'cyber-harness?',
	'hackingBuddyGPT?',
	'numasec?',
	'pentest-ai?',
	'pentest-copilot?',
	'pentest-harness?',
	'sapper-v2?',
	'virga?'
] as const;
const AGENTES = new Set<string>(AGENTES_IA);

/* Los agentes que se aceptan: del vocabulario, sin repetir. */
export function agentesValidos(x: unknown): string[] {
	if (!Array.isArray(x)) return [];
	return [...new Set(x.filter((a): a is string => typeof a === 'string' && AGENTES.has(a)))].sort();
}

export const MAXIMO_MODULOS = 10;
const MODULO = /^[a-z0-9][a-z0-9-]{0,40}$/;

/* Los módulos que se aceptan: identificadores de módulo, sin repetir, como mucho 10. */
export function modulosValidos(x: unknown): string[] {
	if (!Array.isArray(x)) return [];
	return [...new Set(x.filter((m): m is string => typeof m === 'string' && MODULO.test(m)))]
		.sort()
		.slice(0, MAXIMO_MODULOS);
}

export type IndicadorGlobal = {
	valor: string;
	clase: 'ip' | 'red' | 'hash';
	motivo: string;
	caduca: string;
};

export type ListaGlobal = {
	version: 1;
	/*
	 * Desde la 0.32, dentro de lo firmado: una lista de Tor o un estado deseado, firmados con la
	 * misma clave del panel, no pasan por lista global. Opcional porque los paneles anteriores
	 * no lo mandan (verificarLista la acepta como `legado` si tiene forma de lista global); los
	 * nodos anteriores lo ignoran.
	 */
	tipo?: typeof TIPO_LISTA_GLOBAL;
	emitida: string;
	caduca: string;
	indicadores: IndicadorGlobal[];
};

export const TIPO_LISTA_GLOBAL = 'global';

/* firmas: las de las claves nuevas del panel (panel.ts). */
export type ListaFirmada = { lista: string; firma: string; firmas?: Firma[] };

/* Rangos que no se comparten nunca: privados, internos, documentación, multicast. */
const NO_PUBLICAS_V4: [number, number][] = [
	[0x00000000, 8],
	[0x0a000000, 8],
	[0x64400000, 10],
	[0x7f000000, 8],
	[0xa9fe0000, 16],
	[0xac100000, 12],
	[0xc0000000, 24],
	[0xc0000200, 24],
	[0xc0a80000, 16],
	[0xc6120000, 15],
	[0xc6336400, 24],
	[0xcb007100, 24],
	[0xe0000000, 4],
	[0xf0000000, 4]
];

const aEntero = (ip: string) => ip.split('.').reduce((n, o) => (n << 8) + Number(o), 0) >>> 0;

export function esIpPublica(ip: string): boolean {
	const v = isIP(ip);
	if (v === 4) {
		const n = aEntero(ip);
		return !NO_PUBLICAS_V4.some(([red, bits]) => n >>> (32 - bits) === red >>> (32 - bits));
	}
	if (v === 6) {
		/* Solo unicast global (2000::/3), y fuera el rango de documentación
		 * (2001:db8::/32). Se mira el PRIMER HEXTETO, no el primer carácter del
		 * texto: 2:: es 0002::, reservado, no global. */
		return contenidaEn(ip, ['2000::/3']) && !contenidaEn(ip, ['2001:db8::/32']);
	}
	return false;
}

/* Contención y resta de IPs y redes (IPv4 e IPv6): en rangos.ts. */
export { aCidrs, contenidaEn, rango, restar } from './rangos.ts';

/* ---------- la lista global, firmada por el panel ---------- */

const privada = (b64: string) =>
	createPrivateKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'pkcs8' });

export function firmarLista(clavePrivada: string, l: ListaGlobal): ListaFirmada {
	const texto = JSON.stringify(l);
	return {
		lista: texto,
		firma: sign(null, Buffer.from(texto), privada(clavePrivada)).toString('base64')
	};
}

/* Lo que se lee del texto firmado, sin lanzar: un objeto o nada. */
function objetoDe(texto: string): Record<string, unknown> | null {
	try {
		const o = JSON.parse(texto);
		return o && typeof o === 'object' && !Array.isArray(o) ? o : null;
	} catch {
		return null;
	}
}

/* Una fecha de caducidad que no se lee (NaN) no puede valer para siempre. */
const caducada = (caduca: unknown, ahora: number) => {
	const t = typeof caduca === 'string' ? Date.parse(caduca) : NaN;
	return !Number.isFinite(t) || t < ahora;
};

export function verificarLista(
	clavesPanel: string | readonly string[],
	f: ListaFirmada,
	ahora = Date.now()
): { ok: true; lista: ListaGlobal; legado: boolean } | { ok: false; motivo: string } {
	const valida =
		!!f &&
		typeof f.lista === 'string' &&
		!motivoFirmas(f.firmas) &&
		firmadoPorPanel(clavesPanel, f.lista, f.firma, f.firmas);
	if (!valida) return { ok: false, motivo: 'list not signed by Central' };
	const o = objetoDe(f.lista);
	/*
	 * Con tipo, el suyo. Sin tipo (un panel anterior a la 0.32), solo si tiene forma de lista
	 * global: la de Tor ya llevaba el suyo y un estado deseado no trae `indicadores`.
	 */
	if (!o || (o.tipo !== undefined ? o.tipo !== TIPO_LISTA_GLOBAL : !Array.isArray(o.indicadores)))
		return { ok: false, motivo: 'not a global list' };
	const l = o as unknown as ListaGlobal;
	if (l.version !== 1) return { ok: false, motivo: 'unknown list version' };
	if (caducada(l.caduca, ahora)) return { ok: false, motivo: 'list expired' };
	return { ok: true, lista: l, legado: l.tipo === undefined };
}

/* ---------- nodos de salida de Tor, firmados por el panel ---------- */

/*
 * La lista pública del Tor Project, tal como la descargó el panel. Lleva
 * "tipo" para que una firma de esta lista no pueda hacerse pasar por la de
 * otra cosa firmada con la misma clave. Caduca sola: si el panel deja de
 * renovarla, los nodos dejan de usar una lista vieja.
 */
export type ListaTor = {
	version: 1;
	tipo: 'tor';
	fuente: string;
	emitida: string;
	caduca: string;
	ips: string[];
};

export function firmarListaTor(clavePrivada: string, l: ListaTor): ListaFirmada {
	const texto = JSON.stringify(l);
	return {
		lista: texto,
		firma: sign(null, Buffer.from(texto), privada(clavePrivada)).toString('base64')
	};
}

export function verificarListaTor(
	clavesPanel: string | readonly string[],
	f: ListaFirmada,
	ahora = Date.now()
): { ok: true; lista: ListaTor } | { ok: false; motivo: string } {
	const valida =
		!!f &&
		typeof f.lista === 'string' &&
		!motivoFirmas(f.firmas) &&
		firmadoPorPanel(clavesPanel, f.lista, f.firma, f.firmas);
	if (!valida) return { ok: false, motivo: 'list not signed by Central' };
	const l = objetoDe(f.lista) as ListaTor | null;
	if (!l || l.version !== 1 || l.tipo !== 'tor') return { ok: false, motivo: 'not a Tor list' };
	if (caducada(l.caduca, ahora)) return { ok: false, motivo: 'list expired' };
	if (!Array.isArray(l.ips) || l.ips.some((ip) => !isIP(ip)))
		return { ok: false, motivo: 'the list contains something that is not an IP' };
	return { ok: true, lista: l };
}

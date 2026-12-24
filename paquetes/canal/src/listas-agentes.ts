// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las listas de ThreatDefence (agentic-attack-detections, MIT) que usa cada nodo para nombrar a
 * quien le ataca: IP donde responde la consola de un framework de ataque con IA, e IP que un
 * informe con nombre ata a ataques de uno, con su fecha de revisión. Ver
 * docs/diseno/agentes-ataque-threatdefence.md, punto 6.
 *
 * - consolas: la IP tiene a la vista el panel de un framework de ataque.
 * - informes: un informe con nombre ata la IP a ataques de uno, hasta su fecha de revisión.
 * - redes: lo mismo para una red entera (CIDR) de un informe, si es pública y de /16 o más
 *   estrecha en IPv4 (/32 en IPv6): una más ancha sería ruido.
 *
 * Un solo formato para las tres vías: la que va dentro de la imagen de la consola (sin firma,
 * herramientas/paneles/threatdefence.ts), la que reparte el panel por el canal (firmada con la
 * clave del panel, como la de Tor) y la que baja un Community registrado con su token (firmada
 * con la clave del registro, con el certificado de SeguridadSI adjunto, como su licencia).
 *
 * Todo sale de un commit fijado de su repo, nunca de «main»: el técnico lo cambia en el panel.
 * El orden lo da la fecha de ese commit (`fuente.fecha`): un nodo nunca cambia la que tiene por
 * una de un commit anterior, tampoco por la de su imagen.
 *
 * Son una pista para el evento, nunca un bloqueo: las IP de informes son VPS que se reasignan.
 */
import { createHash, createPublicKey, verify } from 'node:crypto';
import { AGENTES_IA, esIpPublica } from './indicadores.ts';
import { aCidrs, rango } from './rangos.ts';
import { verificarDelegacion, type DelegacionFirmada } from './licencia.ts';
import { firmadoPorPanel } from './panel.ts';
import { motivoFirmas, type Confianza, type Firma } from './confianza.ts';
import { MSP_REGISTRO } from './registro.ts';

export const REPO_THREATDEFENCE = 'ThreatDefence/agentic-attack-detections';
export const TIPO_LISTAS_AGENTES = 'listas-agentes';

/*
 * Topes. Hoy son unas 5.800 consolas y 160 IP de informes (~300 KB). Lo que pase de aquí es un
 * fallo de la fuente o de quien la manda, no la realidad: no entra, y el nodo sigue con la suya.
 */
export const MAX_BYTES_LISTAS_AGENTES = 4 * 1024 * 1024;
export const MAX_CONSOLAS = 100_000;
export const MAX_INFORMES = 20_000;
export const MAX_REDES = 2_000;
export const MAX_HONEYPOTS = 50_000;
export const MAX_LICENCIA = 8_192;
/* Lo mínimo para dar por buena una carga de la fuente: menos es un fichero equivocado. */
export const MIN_CONSOLAS = 100;
export const MIN_INFORMES = 10;

export type Confianzas = 'high' | 'medium' | 'low';
export type ConsolaAgente = [agente: string, puerto: number | null, visto: string | null];
export type InformeAgente = [
	agentes: string[],
	actor: string,
	fuente: string,
	reportado: string | null,
	revisar: string,
	confianza: Confianzas
];

export type ListasAgentes = {
	tipo: typeof TIPO_LISTAS_AGENTES;
	version: 1;
	fuente: { repo: typeof REPO_THREATDEFENCE; commit: string; fecha: string };
	/* El aviso MIT de ThreatDefence: va siempre con la lista. */
	licencia: string;
	/* Cuándo la cargó el panel. La de la imagen no lo lleva. */
	emitida?: string;
	consolas: Record<string, ConsolaAgente>;
	informes: Record<string, InformeAgente>;
	/* Redes CIDR de los informes, con la misma fila que una IP. */
	redes: Record<string, InformeAgente>;
	/*
	 * IP que la fuente marca como cebo (honeypot) o de la red que parece un despliegue de cebos
	 * (AS398823, su issue #21). No entran en las otras dos, y el nodo las vuelve a quitar.
	 */
	honeypots: string[];
	/*
	 * Punto 8 (2026-12-10). Opcionales, y en lista aparte a propósito: las filas de `consolas`
	 * siguen con sus tres campos (un nodo viejo descarta toda fila de otro largo) y un nodo viejo,
	 * que reconstruye la lista solo con los campos que conoce, ignora lo que no conoce.
	 * - `consolasProbables`: IP de `consolas` cuya detección la fuente da por probable
	 *   («basic auth realm (probable)»); el resto se da por segura.
	 * - `revisarConsolas`: desde cuándo conviene volver a mirar las consolas (90 días tras el
	 *   commit): un panel expuesto cambia de manos en semanas.
	 */
	consolasProbables?: string[];
	revisarConsolas?: string;
};

/*
 * Firmada: `firma`/`firmas` con la clave del panel (canal) o, con `delegacion`, `firma` con la
 * clave del registro y el certificado que la autoriza (Community registrado).
 */
export type ListasAgentesFirmadas = {
	lista: string;
	firma: string;
	firmas?: Firma[];
	delegacion?: DelegacionFirmada;
};

export const huellaListasAgentes = (texto: string) =>
	createHash('sha256').update(texto).digest('hex');

/* ---------- construir desde la fuente ---------- */

/*
 * Sus nombres de framework (la columna `framework` de sus CSV) -> los nuestros (AGENTES_IA).
 * Un nombre por cada slug que usan sus indicadores o sus consolas: sin él, el agente no se
 * nombra. Agent Zero no está a propósito: es un agente general.
 */
export const NOMBRES_FRAMEWORK: Record<string, string> = {
	artex: 'ARTEX',
	antifox: 'AntiFox',
	hexstrike: 'HexStrike',
	cyberstrikeai: 'CyberStrikeAI',
	redamon: 'RedAmon',
	xalgorix: 'Xalgorix',
	pentestswarm: 'Pentest Swarm',
	pentagi: 'PentAGI',
	cairn: 'Cairn',
	strix: 'Strix',
	hermes: 'Hermes Agent',
	/* Los que trae la fuente desde 6bb1bad; los nombres, los de su exposure/README.md. */
	autocve: 'AutoCVE',
	'vulnerator-ai': 'Vulnerator AI',
	cyberstrike: 'CyberStrike',
	decepticon: 'Decepticon',
	aida: 'AIDA',
	bugtraceai: 'BugTraceAI',
	chufeng: 'Chufeng Agent Core',
	z3r0: 'Z3r0',
	airecon: 'AIRecon',
	'cyber-harness': 'cyber-harness',
	luan1aoagent: 'LuaN1aoAgent',
	'open-kritt': 'open-kritt',
	'pentest-copilot': 'pentest-copilot',
	'pentest-harness': 'pentest-harness',
	redcell: 'REDCELL',
	t3mp3st: 'T3MP3ST',
	vigilo: 'Vigilo',
	wormxgpt: 'WormXGPT',
	/*
	 * Agentes que aún no tenían nombre (2026-12-08), y slugs alternativos que difieren de los
	 * de ThreatDefence para el mismo agente.
	 */
	viper: 'Viper',
	deepaudit: 'DeepAudit',
	vulnclaw: 'VulnClaw',
	'strikeagent-atkbrain': 'StrikeAgent AtkBrain-Flash',
	muteki: 'Muteki',
	'sapper-v2': 'sapper-v2',
	agenticpentest: 'AgenticPentest',
	'hermes-agent': 'Hermes Agent',
	'chufeng-agent-core': 'Chufeng Agent Core',
	/*
	 * El resto de los slugs de iocs/indicators.csv de b82d006 (2026-12-10), con el nombre del
	 * título de su carpeta en frameworks/. Los que ya tenían nombre en quien-es-agentes.ts
	 * (Pensar Apex, Blitz Strike…) lo conservan.
	 */
	'agentic-bug-hunter': 'Agentic Bug Hunter',
	apex: 'Pensar Apex',
	ares: 'Ares',
	'aria-x': 'ARIA-X',
	artemis: 'ARTEMIS',
	autopentester: 'AutoPentester',
	autopt: 'AutoPT',
	blitzstrike: 'Blitz Strike',
	breachweave: 'BreachWeave',
	'burp-ai-agent': 'Burp AI Agent',
	cai: 'CAI',
	cain: 'Cain',
	'chying-agent': 'CHYing-agent',
	clearwing: 'Clearwing',
	clpz: 'CLPZ',
	cochise: 'Cochise',
	'ctf-agent': 'CTF Agent',
	'cyber-autoagent': 'Cyber-AutoAgent',
	cybermes: 'Cybermes',
	darkmoon: 'DarkMoon',
	'deadend-cli': 'Deadend CLI',
	'exploit-agent': 'exploit_agent',
	'ghostcrew-pentestagent': 'PentestAgent (GH05TCREW)',
	guardian: 'Guardian',
	'h-pentest': 'H-Pentest',
	hackingbuddygpt: 'hackingBuddyGPT',
	hacksynth: 'HackSynth',
	/* Una copia de HexStrike con su propio nombre: casi siempre comparte indicadores con ella. */
	'hexstrike-redteam': 'Hexstrike-redteam',
	incalmo: 'Incalmo',
	kaligpt: 'KaliGPT',
	lazyown: 'LazyOwn',
	'mcp-kali-server': 'MCP Kali Server',
	mitsu: 'Mitsu',
	nebula: 'Nebula',
	neurosploit: 'NeuroSploit',
	numasec: 'numasec',
	nyxstrike: 'NyxStrike',
	openhack: 'OpenHack',
	'pentest-agent-suite': 'Pentest Agent Suite',
	'pentest-ai': 'pentest-ai',
	pentestagent: 'PentestAgent',
	pentestcode: 'PentestCode',
	pentesterflow: 'PentesterFlow',
	pentestgpt: 'PentestGPT',
	'prompt-packs': 'Offensive prompt packs',
	raptor: 'RAPTOR',
	redai: 'RedAI',
	'sage-mythic': 'Sage (Mythic)',
	shannon: 'Shannon',
	virga: 'virga',
	vulnbot: 'VulnBot',
	zerosecurity: '0security'
};
const NOMBRES = NOMBRES_FRAMEWORK;
/*
 * Agentes generales que alguien deja abiertos: una consola expuesta no es un panel de ataque
 * (su exposure/README.md lo dice de Hermes Agent y de Agent Zero). No entran en `consolas`;
 * sus User-Agent y sus informes de operador sí se reconocen.
 */
export const AGENTES_GENERALES = new Set(['hermes', 'hermes-agent', 'agent-zero']);
const REDES_CEBO = new Set(['AS398823']);
const AGENTES = new Set<string>(AGENTES_IA);
const FECHA = /^\d{4}-\d{2}-\d{2}$/;
const FECHA_HORA = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const COMMIT = /^[0-9a-f]{40}$/;
const TEXTO = /^[\w .,:;()/&'+#@-]{0,120}$/;
const CONFIANZAS = new Set(['high', 'medium', 'low']);

/* CSV (RFC 4180): comillas dobles, comas y saltos de línea dentro de un campo. */
export function leerCsv(texto: string): Record<string, string>[] {
	const filas: string[][] = [];
	let fila: string[] = [];
	let campo = '';
	let entre = false;
	for (let i = 0; i < texto.length; i++) {
		const c = texto[i];
		if (entre) {
			if (c === '"' && texto[i + 1] === '"') {
				campo += '"';
				i++;
			} else if (c === '"') entre = false;
			else campo += c;
		} else if (c === '"') entre = true;
		else if (c === ',') {
			fila.push(campo);
			campo = '';
		} else if (c === '\n' || c === '\r') {
			if (c === '\r' && texto[i + 1] === '\n') i++;
			fila.push(campo);
			filas.push(fila);
			fila = [];
			campo = '';
		} else campo += c;
	}
	if (campo || fila.length) {
		fila.push(campo);
		filas.push(fila);
	}
	const [cabecera, ...resto] = filas;
	if (!cabecera) return [];
	return resto
		.filter((f) => f.length > 1 || f[0])
		.map((f) => Object.fromEntries(cabecera.map((k, i) => [k.trim(), f[i] ?? ''])));
}

const fechaDe = (v: string | undefined) => {
	const t = (v ?? '').trim();
	return FECHA.test(t) ? t : null;
};
const textoDe = (v: string | undefined) => {
	const t = (v ?? '').split(/\s+/).filter(Boolean).join(' ').slice(0, 120);
	return TEXTO.test(t) ? t : '';
};
/* Normalizada (IPv6 en minúsculas, sin ceros de más) y pública, o null. */
function ipPublica(v: string | undefined): string | null {
	const t = (v ?? '').trim();
	if (!esIpPublica(t)) return null;
	if (!t.includes(':')) return t;
	try {
		return new URL(`http://[${t}]/`).hostname.slice(1, -1);
	} catch {
		return null;
	}
}

/*
 * Una red CIDR pública de /16 o más estrecha (IPv4) o de /32 o más estrecha (IPv6), escrita
 * como la escribe aCidrs (base alineada, IPv6 abreviada), o null. Una de /32 (/128) es una IP
 * suelta: va a `informes`, no aquí.
 */
export function redPublica(v: string | undefined): string | null {
	const t = (v ?? '').trim();
	if (!t.includes('/')) return null;
	const r = rango(t);
	if (!r) return null;
	const [cidr, ...mas] = aCidrs(r);
	if (!cidr || mas.length || !cidr.includes('/')) return null;
	const [base, prefijo] = cidr.split('/');
	if (Number(prefijo) < (r.familia === 4 ? 16 : 32) || !esIpPublica(base)) return null;
	return cidr;
}

/*
 * Las listas desde los ficheros de su repo en un commit: exposure/consoles.csv,
 * iocs/indicators.csv y LICENSE. Lanza si sale demasiado poco (fichero equivocado).
 */
export function construirListasAgentes(e: {
	consolas: string;
	indicadores: string;
	licencia: string;
	commit: string;
	fecha: string;
}): ListasAgentes {
	if (!COMMIT.test(e.commit)) throw new Error('the commit must be 40 hex characters');
	if (!FECHA_HORA.test(e.fecha)) throw new Error('the commit date is not an ISO date');
	const honeypots = new Set<string>();
	const consolas = new Map<string, ConsolaAgente>();
	const probables = new Set<string>();
	for (const f of leerCsv(e.consolas)) {
		const ip = ipPublica(f.address);
		if (!ip) continue;
		if ((f.honeypot ?? '').trim() || REDES_CEBO.has((f.asn ?? '').trim())) {
			honeypots.add(ip);
			continue;
		}
		const slug = (f.framework ?? '').trim().toLowerCase();
		const agente = AGENTES_GENERALES.has(slug) ? undefined : NOMBRES[slug];
		if (!agente) continue;
		const visto = fechaDe(f.last_seen);
		const previa = consolas.get(ip);
		const probable = /probable/i.test(f.matched_on ?? '');
		/* Una IP con varios paneles: el visto más reciente manda. */
		if (!previa || (visto ?? '') > (previa[2] ?? '')) {
			const p = Number((f.port ?? '').trim());
			consolas.set(ip, [agente, Number.isInteger(p) && p > 0 && p < 65536 ? p : null, visto]);
			if (probable) probables.add(ip);
			else probables.delete(ip);
		}
	}
	const informes = new Map<string, InformeAgente>();
	const redes = new Map<string, InformeAgente>();
	for (const f of leerCsv(e.indicadores)) {
		if (f.type !== 'ipv4' && f.type !== 'ipv6') continue;
		/* Una red entera (CIDR) va aparte, y solo si es pública y no demasiado grande. */
		const suelta = (f.value ?? '').replace(/\/(32|128)\s*$/, '');
		const ip = ipPublica(suelta);
		const red = ip ? null : redPublica(f.value);
		const destino = red ? redes : informes;
		const revisar = fechaDe(f.review_by);
		const agentes = [
			...new Set(
				(f.framework ?? '')
					.toLowerCase()
					.split(/\s+/)
					.flatMap((a) => (NOMBRES[a] ? [NOMBRES[a]] : []))
			)
		].sort();
		if (!(ip ?? red) || !revisar || !agentes.length) continue;
		const c = (f.confidence ?? '').trim();
		destino.set((ip ?? red)!, [
			agentes,
			textoDe(f.actor),
			textoDe(f.source),
			fechaDe(f.reported),
			revisar,
			(CONFIANZAS.has(c) ? c : 'low') as Confianzas
		]);
	}
	for (const ip of honeypots) {
		consolas.delete(ip);
		informes.delete(ip);
	}
	if (consolas.size < MIN_CONSOLAS || informes.size < MIN_INFORMES)
		throw new Error(
			`too little: ${consolas.size} consoles and ${informes.size} report IPs (wrong file?)`
		);
	const orden = <T>(m: Map<string, T>) =>
		Object.fromEntries([...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
	return {
		tipo: TIPO_LISTAS_AGENTES,
		version: 1,
		fuente: { repo: REPO_THREATDEFENCE, commit: e.commit, fecha: e.fecha },
		licencia: e.licencia.slice(0, MAX_LICENCIA),
		consolas: orden(consolas),
		informes: orden(informes),
		redes: orden(redes),
		honeypots: [...honeypots].sort(),
		...(probables.size
			? { consolasProbables: [...probables].filter((ip) => consolas.has(ip)).sort() }
			: {}),
		revisarConsolas: new Date(Date.parse(e.fecha) + 90 * 86_400_000).toISOString().slice(0, 10)
	};
}

/* ---------- leer y comprobar ---------- */

export type Leidas = { ok: true; listas: ListasAgentes; descartadas: number };
export type Rechazo = { ok: false; motivo: string };

const esObjeto = (x: unknown): x is Record<string, unknown> =>
	!!x && typeof x === 'object' && !Array.isArray(x);

function consolaValida(x: unknown): x is ConsolaAgente {
	if (!Array.isArray(x) || x.length !== 3) return false;
	const [a, p, v] = x;
	return (
		typeof a === 'string' &&
		AGENTES.has(a) &&
		(p === null || (Number.isInteger(p) && p > 0 && p < 65536)) &&
		(v === null || (typeof v === 'string' && FECHA.test(v)))
	);
}

function informeValido(x: unknown): x is InformeAgente {
	if (!Array.isArray(x) || x.length !== 6) return false;
	const [ag, actor, fuente, rep, rev, conf] = x;
	return (
		Array.isArray(ag) &&
		ag.length > 0 &&
		ag.length <= 12 &&
		ag.every((a) => typeof a === 'string' && AGENTES.has(a)) &&
		typeof actor === 'string' &&
		TEXTO.test(actor) &&
		typeof fuente === 'string' &&
		TEXTO.test(fuente) &&
		(rep === null || (typeof rep === 'string' && FECHA.test(rep))) &&
		typeof rev === 'string' &&
		FECHA.test(rev) &&
		typeof conf === 'string' &&
		CONFIANZAS.has(conf)
	);
}

/*
 * La forma de unas listas ya parseadas. Lo de fuera (tipo, versión, fuente, licencia, topes)
 * tiene que estar bien o no vale nada; una fila que no encaja o que es de un cebo se quita y se
 * cuenta, y el resto vale.
 */
export function validarListasAgentes(x: unknown): Leidas | Rechazo {
	if (!esObjeto(x) || x.tipo !== TIPO_LISTAS_AGENTES)
		return { ok: false, motivo: 'not an attack-agent list' };
	if (x.version !== 1) return { ok: false, motivo: 'unknown list version' };
	const f = x.fuente as Record<string, unknown> | undefined;
	if (
		!esObjeto(f) ||
		f.repo !== REPO_THREATDEFENCE ||
		typeof f.commit !== 'string' ||
		!COMMIT.test(f.commit) ||
		typeof f.fecha !== 'string' ||
		!FECHA_HORA.test(f.fecha)
	)
		return { ok: false, motivo: 'malformed source' };
	if (typeof x.licencia !== 'string' || !x.licencia.trim() || x.licencia.length > MAX_LICENCIA)
		return { ok: false, motivo: 'the license notice is missing' };
	if (x.emitida !== undefined && (typeof x.emitida !== 'string' || !FECHA_HORA.test(x.emitida)))
		return { ok: false, motivo: 'malformed issue date' };
	/* Las de antes de las redes no las traen: vacías. */
	const brutas = x.redes === undefined ? {} : x.redes;
	if (
		!esObjeto(x.consolas) ||
		!esObjeto(x.informes) ||
		!esObjeto(brutas) ||
		!Array.isArray(x.honeypots)
	)
		return { ok: false, motivo: 'malformed lists' };
	const nc = Object.keys(x.consolas).length;
	const ni = Object.keys(x.informes).length;
	const nr = Object.keys(brutas).length;
	if (
		nc > MAX_CONSOLAS ||
		ni > MAX_INFORMES ||
		nr > MAX_REDES ||
		x.honeypots.length > MAX_HONEYPOTS
	)
		return { ok: false, motivo: 'the list is too large' };
	const cebos = new Set(
		x.honeypots.filter((h): h is string => typeof h === 'string' && esIpPublica(h))
	);
	let descartadas = x.honeypots.length - cebos.size;
	const consolas: Record<string, ConsolaAgente> = {};
	for (const [ip, c] of Object.entries(x.consolas)) {
		if (esIpPublica(ip) && !cebos.has(ip) && consolaValida(c)) consolas[ip] = c;
		else descartadas++;
	}
	const informes: Record<string, InformeAgente> = {};
	for (const [ip, i] of Object.entries(x.informes)) {
		if (esIpPublica(ip) && !cebos.has(ip) && informeValido(i)) informes[ip] = i;
		else descartadas++;
	}
	const redes: Record<string, InformeAgente> = {};
	for (const [cidr, i] of Object.entries(brutas)) {
		if (redPublica(cidr) === cidr && informeValido(i)) redes[cidr] = i;
		else descartadas++;
	}
	return {
		ok: true,
		descartadas,
		listas: {
			tipo: TIPO_LISTAS_AGENTES,
			version: 1,
			fuente: { repo: REPO_THREATDEFENCE, commit: f.commit, fecha: f.fecha },
			licencia: x.licencia,
			...(typeof x.emitida === 'string' ? { emitida: x.emitida } : {}),
			consolas,
			informes,
			redes,
			honeypots: [...cebos].sort(),
			...(Array.isArray(x.consolasProbables)
				? {
						consolasProbables: x.consolasProbables
							.filter((ip): ip is string => typeof ip === 'string' && ip in consolas)
							.sort()
					}
				: {}),
			...(typeof x.revisarConsolas === 'string' && FECHA.test(x.revisarConsolas)
				? { revisarConsolas: x.revisarConsolas }
				: {})
		}
	};
}

/*
 * ¿Es `nueva` más nueva que `actual`? Por la fecha del commit de la fuente. Con la misma fecha
 * (el mismo commit cargado otra vez), no: no hay nada nuevo que tomar.
 */
export const masNuevaListasAgentes = (
	nueva: Pick<ListasAgentes, 'fuente'>,
	actual: Pick<ListasAgentes, 'fuente'> | null
) => !actual || Date.parse(nueva.fuente.fecha) > Date.parse(actual.fuente.fecha);

/* La firma de la clave del registro: solo Ed25519, como la de sus licencias. */
function firmaEd25519(clave: string, texto: string, firma: string) {
	try {
		const k = createPublicKey({ key: Buffer.from(clave, 'base64'), format: 'der', type: 'spki' });
		if (k.asymmetricKeyType !== 'ed25519') return false;
		return verify(null, Buffer.from(texto), k, Buffer.from(firma, 'base64'));
	} catch {
		return false;
	}
}

/*
 * Comprueba unas listas firmadas que llegan de fuera:
 * - `panel`: las claves del panel en que confía el nodo (por el canal);
 * - `publicacion`: sus claves de publicación (un Community registrado): el certificado adjunto
 *   tiene que ser del registro y valer con ellas, y la lista estar firmada por su clave.
 * El tamaño se mira antes que nada.
 */
export function verificarListasAgentes(
	f: unknown,
	claves: { panel: string | readonly string[] } | { publicacion: string | Confianza },
	ahora = Date.now()
): Leidas | Rechazo {
	const x = f as ListasAgentesFirmadas;
	if (!esObjeto(x) || typeof x.lista !== 'string' || typeof x.firma !== 'string')
		return { ok: false, motivo: 'does not have the form of a signed list' };
	if (Buffer.byteLength(x.lista) > MAX_BYTES_LISTAS_AGENTES)
		return { ok: false, motivo: 'the list is too large' };
	if ('panel' in claves) {
		if (x.delegacion !== undefined)
			return { ok: false, motivo: 'a list from Central carries no certificate' };
		if (motivoFirmas(x.firmas) || !firmadoPorPanel(claves.panel, x.lista, x.firma, x.firmas))
			return { ok: false, motivo: 'list not signed by Central' };
	} else {
		const d = verificarDelegacion(claves.publicacion, x.delegacion, ahora);
		if (!d.ok) return { ok: false, motivo: d.motivo };
		if (d.delegacion.msp !== MSP_REGISTRO)
			return { ok: false, motivo: 'the certificate is not the registration one' };
		if (!firmaEd25519(d.delegacion.clavePublica, x.lista, x.firma))
			return { ok: false, motivo: 'list not signed by the registration key' };
	}
	let o: unknown;
	try {
		o = JSON.parse(x.lista);
	} catch {
		return { ok: false, motivo: 'the signed content is not JSON' };
	}
	const v = validarListasAgentes(o);
	if (v.ok && v.listas.emitida === undefined)
		return { ok: false, motivo: 'a signed list carries its issue date' };
	return v;
}

/* ---------- bajar la fuente ---------- */

const MAX_FICHERO = 8 * 1024 * 1024;

/*
 * Baja de su repo, en ese commit, lo que hace falta para construir las listas (la fecha del
 * commit, de la API de GitHub) y las construye. Lo usan el panel (listas-agentes.ts de la
 * central) y herramientas/paneles/threatdefence.ts, para la de la imagen: así las dos salen
 * del mismo código.
 */
export async function bajarListasAgentes(
	commit: string,
	pedir: typeof fetch = fetch
): Promise<ListasAgentes> {
	if (!COMMIT.test(commit)) throw new Error('the commit must be 40 hex characters');
	const leer = async (url: string) => {
		const r = await pedir(url, {
			headers: { accept: 'application/json, text/plain', 'user-agent': 'sugardaddy-central' },
			signal: AbortSignal.timeout(60_000)
		});
		if (!r.ok) throw new Error(`${new URL(url).hostname} responded ${r.status}`);
		const t = await r.text();
		if (t.length > MAX_FICHERO) throw new Error('a source file is too large');
		return t;
	};
	const raw = (ruta: string) =>
		leer(`https://raw.githubusercontent.com/${REPO_THREATDEFENCE}/${commit}/${ruta}`);
	const [consolas, indicadores, licencia, datos] = await Promise.all([
		raw('exposure/consoles.csv'),
		raw('iocs/indicators.csv'),
		raw('LICENSE'),
		leer(`https://api.github.com/repos/${REPO_THREATDEFENCE}/commits/${commit}`)
	]);
	let fecha: unknown;
	try {
		const d = JSON.parse(datos) as { sha?: unknown; commit?: { committer?: { date?: unknown } } };
		if (d.sha !== commit) throw new Error();
		fecha = d.commit?.committer?.date;
	} catch {
		throw new Error('GitHub did not return that commit');
	}
	if (typeof fecha !== 'string' || !FECHA_HORA.test(fecha))
		throw new Error('GitHub did not return the commit date');
	return construirListasAgentes({ consolas, indicadores, licencia, commit, fecha });
}

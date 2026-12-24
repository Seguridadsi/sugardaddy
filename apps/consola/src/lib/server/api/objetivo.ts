// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Qué entiende propose_artifact (guiado.ts) del objetivo que escribe un agente
 * («Detect attackers scanning for exposed databases and admin panels…»). Sin
 * base de datos: se prueba sola (objetivo.spec.ts).
 *
 * Antes se buscaba cada palabra tal cual dentro del texto del módulo, y
 * «databases» no casaba con «database» mientras «internet» o «attackers»
 * casaban con casi todo. Ahora:
 * - cada palabra se reduce a una raíz sencilla (plurales y -ing/-ed);
 * - las palabras de relleno de un objetivo de detección no cuentan;
 * - cada palabra se lleva a un CONCEPTO con sus sinónimos del dominio
 *   (database: db, sql, mysql, mongodb, redis…; admin panel: console,
 *   dashboard, portal…), y un módulo casa con el concepto si su texto tiene
 *   cualquiera de ellos;
 * - el texto del módulo es su id, nombre, descripción, lo que detecta, dónde se
 *   pone, las plantillas en que va y el nombre del servicio de sus
 *   puertos (27017 → mongodb).
 * Se puntúa por concepto, no por palabra: «admin panels» es una cosa, no dos.
 */

/* Las palabras que no dicen nada de qué trampa poner. */
const VACIAS = new Set(
	(
		'the and for with that this from into over under some what which where when will would should could have has ' +
		'deploy decoy honeypot want need please more less our your their them they network sensor ' +
		'detect detection attacker attack scan scann scanner expose expos internet external find catch look who try anyone ' +
		'someone people thing using use via any all also like such other'
	).split(' ')
);

/* Una raíz sencilla: lo justo para que el plural o el gerundio casen con el singular. */
export function raiz(p: string): string {
	let w = p.toLowerCase();
	if (w.length > 4 && w.endsWith('ies')) return w.slice(0, -3) + 'y';
	if (w.length > 5 && w.endsWith('ing')) w = w.slice(0, -3);
	else if (w.length > 4 && w.endsWith('ed')) w = w.slice(0, -2);
	else if (w.length > 4 && /(ss|x|z|ch|sh)es$/.test(w)) w = w.slice(0, -2);
	else if (w.length > 3 && w.endsWith('s') && !w.endsWith('ss')) w = w.slice(0, -1);
	return w;
}

/* Las palabras de un texto, sin tildes y en raíz. */
export function palabrasDe(texto: string): string[] {
	return texto
		.toLowerCase()
		.normalize('NFD')
		.replace(/[̀-ͯ]/g, '')
		.split(/[^a-z0-9]+/)
		.filter(Boolean)
		.map(raiz);
}

/*
 * Los conceptos del dominio con sus sinónimos (ya en raíz). Una palabra del
 * objetivo que esté en uno trae todo el grupo.
 */
export const CONCEPTOS: Record<string, string[]> = {
	database: [
		'database',
		'db',
		'sql',
		'nosql',
		'mysql',
		'mariadb',
		'postgres',
		'postgresql',
		'mongodb',
		'mongo',
		'redis',
		'memcached',
		'memcache',
		'elasticsearch',
		'elastic',
		'mssql',
		'sqlserver',
		'oracle',
		'cassandra',
		'couchdb',
		'vector',
		'datastore',
		'dump'
	],
	'admin panel': [
		'admin',
		'administration',
		'administrator',
		'panel',
		'console',
		'dashboard',
		'management',
		'portal',
		'webadmin',
		'phpmyadmin',
		'cpanel',
		'backoffice',
		'login'
	],
	'remote access': ['remote', 'rdp', 'ssh', 'vnc', 'telnet', 'shell'],
	'file share': ['file', 'share', 'smb', 'ftp', 'tftp', 'nfs', 'webdav', 'nas', 'svn', 'git'],
	mail: ['mail', 'email', 'smtp', 'imap', 'pop3', 'exchange', 'owa'],
	vpn: ['vpn', 'gateway'],
	'active directory': ['active', 'directory', 'ldap', 'kerberos', 'domain', 'controller', 'ad'],
	web: ['web', 'http', 'https', 'website', 'site'],
	industrial: ['ic', 'scada', 'plc', 'modbu', 's7', 'ot', 'industrial', 'hmi'],
	iot: ['iot', 'camera', 'printer', 'router', 'upnp', 'device'],
	cloud: ['cloud', 's3', 'bucket', 'kubernete', 'k8', 'docker', 'container'],
	ai: ['ai', 'llm', 'agent', 'mcp', 'chatbot', 'model']
};

/* De palabra (raíz) a concepto: la primera que la nombra. */
const DE_PALABRA = new Map<string, string>();
/* Los términos, en raíz como las palabras con que se comparan («memcached» → «memcach»). */
const TERMINOS: Record<string, string[]> = Object.fromEntries(
	Object.entries(CONCEPTOS).map(([c, ts]) => [c, [...new Set(ts.map(raiz))]])
);
for (const [c, ts] of Object.entries(TERMINOS))
	for (const t of ts) if (!DE_PALABRA.has(t)) DE_PALABRA.set(t, c);

/* El servicio de los puertos más conocidos, para casar el objetivo con lo que publica. */
const SERVICIO_DE_PUERTO: Record<number, string> = {
	21: 'ftp',
	22: 'ssh',
	23: 'telnet',
	25: 'smtp',
	69: 'tftp',
	80: 'http',
	102: 's7',
	110: 'pop3',
	143: 'imap',
	161: 'snmp',
	389: 'ldap',
	443: 'https',
	445: 'smb',
	502: 'modbu',
	1433: 'mssql',
	1521: 'oracle',
	2375: 'docker',
	3306: 'mysql',
	3389: 'rdp',
	5432: 'postgresql',
	5900: 'vnc',
	6379: 'redis',
	8080: 'http',
	9200: 'elasticsearch',
	11211: 'memcached',
	27017: 'mongodb'
};
export const serviciosDePuertos = (puertos: string[]) =>
	puertos.map((p) => SERVICIO_DE_PUERTO[Number(p.split('/')[0])]).filter((x): x is string => !!x);

export type Objetivo = {
	/* Las palabras con que se busca (raíces), para enseñar qué se entendió. */
	palabras: string[];
	/* Lo que se busca: un concepto con sus términos, o una palabra suelta. */
	buscados: { clave: string; terminos: string[] }[];
};

export function entenderObjetivo(texto: string): Objetivo {
	const palabras = [...new Set(palabrasDe(texto).filter((p) => p.length >= 2 && !VACIAS.has(p)))]
		.filter((p) => p.length >= 3 || DE_PALABRA.has(p))
		.slice(0, 30);
	const buscados: Objetivo['buscados'] = [];
	const vistos = new Set<string>();
	for (const p of palabras) {
		const c = DE_PALABRA.get(p);
		const clave = c ?? p;
		if (vistos.has(clave)) continue;
		vistos.add(clave);
		buscados.push({ clave, terminos: c ? TERMINOS[c] : [p] });
	}
	return { palabras, buscados };
}

/* Si una palabra del módulo es el término: igual, o lo contiene si el término es largo (postgres → postgresql). */
const casa = (palabra: string, termino: string) =>
	palabra === termino || (termino.length >= 5 && palabra.startsWith(termino));

/*
 * Lo que casa de un objetivo con un módulo: los conceptos encontrados y si
 * alguno está en su nombre o su id (pesa más).
 */
export function coincidencias(
	o: Objetivo,
	modulo: { nombre: string; resto: string }
): { claves: string[]; enNombre: number } {
	const delNombre = new Set(palabrasDe(modulo.nombre));
	const todas = [...delNombre, ...palabrasDe(modulo.resto)];
	const claves: string[] = [];
	let enNombre = 0;
	for (const b of o.buscados) {
		if (!b.terminos.some((t) => todas.some((w) => casa(w, t)))) continue;
		claves.push(b.clave);
		if (b.terminos.some((t) => [...delNombre].some((w) => casa(w, t)))) enNombre++;
	}
	return { claves, enNombre };
}

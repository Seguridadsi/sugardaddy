// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Un mismo mundo en todas las trampas (dejar actuar, idea 3 de ArtexPot,
 * docs/diseno/artexpot-nebusec.md): la empresa simulada es la misma en todas
 * las trampas de un sensor. Las mismas personas (con la convención de
 * usuarios de la casa), el mismo dominio y los mismos equipos, que son las
 * DEMÁS trampas de verdad, con un nombre de la red de la empresa
 * (camuflaje.ts), su dirección y su puerto. Así lo que el atacante encuentra
 * en una (un /etc/hosts, un .env, un historial) le sirve en la siguiente, y
 * cada salto es otra trampa.
 *
 * Al sensor le llega en ${sd.mundo} con una forma cerrada, sin JSON, que el
 * sensor comprueba antes de pasarla a la trampa (despliegue.go, esMundo):
 *
 *     d=acme.es;e=Acme;p=jgarcia/Juan Garcia,…;h=db/acme-db03/10.0.0.5/3306/webapp/Clave-1,…;a=jgarcia/Clave-2
 *
 * d: dominio; e: nombre de la empresa (vacío si no hay dominio de verdad);
 * p: personas (usuario/nombre), la primera es quien administra; h: equipos
 * (clase/nombre/dirección/puerto/usuario/clave); a: el acceso a la PROPIA
 * trampa (usuario/clave), el que las demás dejan ver. Todo ASCII.
 *
 * Las credenciales cierran la cadena (idea 4): lo que una trampa deja ver (un
 * .env, un script, un historial) abre la siguiente, y la consola reconoce al
 * recibir que se usó (credencialDelMundo) y cuenta los pasos. Las trampas de cara a internet
 * no llevan el dominio de la empresa (como en el camuflaje): un mundo con
 * corp.local y sin nombre de empresa.
 *
 * Determinista con la semilla de la instalación: el mismo mundo en cada plan.
 * Puro (sin base ni red).
 */
import { createHash } from 'node:crypto';
import { prefijoDe, proponer } from '#lib/camuflaje.ts';
import { migaValida, MAX_MIGAS, type Miga } from './migas';

export const MAX_PERSONAS = 6;
export const DOMINIO_NEUTRO = 'corp.local';

export type Persona = { usuario: string; nombre: string };
export type Acceso = { usuario: string; clave: string };
export type Equipo = { clase: string; nombre: string; direccion: string; puerto: number } & Acceso;
export type Mundo = {
	dominio: string;
	empresa: string;
	personas: Persona[];
	equipos: Equipo[];
	acceso: Acceso;
};

/* Nombres corrientes, sin acentos: van a /etc/passwd y a nombres de usuario. */
const NOMBRES = [
	'Juan',
	'Marta',
	'Carlos',
	'Laura',
	'David',
	'Elena',
	'Javier',
	'Lucia',
	'Pablo',
	'Sara',
	'Miguel',
	'Ana',
	'Sergio',
	'Cristina',
	'Alberto',
	'Raquel'
];
const APELLIDOS = [
	'Garcia',
	'Martinez',
	'Lopez',
	'Sanchez',
	'Gonzalez',
	'Perez',
	'Rodriguez',
	'Fernandez',
	'Gomez',
	'Diaz',
	'Moreno',
	'Alvarez',
	'Romero',
	'Navarro',
	'Torres',
	'Ruiz'
];

/* La convención de usuarios de la casa: una por instalación. */
const CONVENCIONES: ((n: string, a: string) => string)[] = [
	(n, a) => `${n[0]}${a}`,
	(n, a) => `${n[0]}.${a}`,
	(n, a) => `${n}.${a}`,
	(n, a) => `${a}${n[0]}`
];

/*
 * La clase de equipo de cada módulo (lo que buscan las trampas que leen el mundo:
 * db para un .env, bak para las copias…) y el rol de su nombre (acme-db03).
 */
const CLASES: Record<string, [clase: string, rol: string]> = {
	cowrie: ['ssh', 'app'],
	mysql: ['db', 'db'],
	postgresql: ['db', 'pg'],
	mssql: ['db', 'sql'],
	oracle: ['db', 'ora'],
	mongodb: ['db', 'mongo'],
	redis: ['cache', 'redis'],
	memcached: ['cache', 'mc'],
	elasticsearch: ['search', 'elk'],
	smb: ['fs', 'fs'],
	nas: ['fs', 'nas'],
	webdav: ['fs', 'files'],
	ftp: ['ftp', 'ftp'],
	tftp: ['ftp', 'tftp'],
	'web-vulnerable': ['web', 'intranet'],
	'login-web': ['web', 'portal'],
	'portal-agentes': ['dev', 'dev'],
	git: ['git', 'git'],
	svn: ['git', 'svn'],
	'registro-paquetes': ['dev', 'pkg'],
	'controlador-dominio': ['dc', 'dc'],
	rdp: ['rdp', 'ts'],
	vnc: ['rdp', 'vnc'],
	correo: ['mail', 'mail'],
	'consola-copias': ['bak', 'bak'],
	hipervisor: ['virt', 'esx'],
	'erp-pyme': ['erp', 'erp'],
	sap: ['erp', 'sap'],
	impresora: ['prn', 'prn'],
	'api-docker': ['dev', 'docker'],
	'api-interna': ['dev', 'api']
};

/* Bytes estables de la semilla, por etiqueta. */
function flujo(semilla: string, etiqueta: string): Buffer {
	return createHash('sha256').update(`${semilla}\0mundo\0${etiqueta}`).digest();
}

/* Las personas: distintas entre sí, con la convención de la casa. */
export function personas(semilla: string): Persona[] {
	const b = flujo(semilla, 'personas');
	const conv = CONVENCIONES[b[0] % CONVENCIONES.length];
	const r: Persona[] = [];
	const usados = new Set<string>();
	for (let i = 1; r.length < MAX_PERSONAS && i + 1 < b.length; i += 2) {
		const n = NOMBRES[b[i] % NOMBRES.length];
		const a = APELLIDOS[b[i + 1] % APELLIDOS.length];
		const usuario = conv(n, a).toLowerCase();
		if (usados.has(usuario)) continue;
		usados.add(usuario);
		r.push({ usuario, nombre: `${n} ${a}` });
	}
	return r;
}

/* El usuario de servicio de cada clase, si no es una persona. */
const USUARIOS_CLASE: Record<string, string> = {
	db: 'webapp',
	cache: 'app',
	search: 'elastic',
	fs: 'svc_files',
	ftp: 'ftpuser',
	bak: 'backup',
	git: 'deploy',
	dev: 'deploy',
	dc: 'svc_ldap',
	mail: 'noreply',
	erp: 'erpadmin',
	virt: 'vadmin'
};
const PALABRAS = ['Sol', 'Mar', 'Rio', 'Luna', 'Norte', 'Faro', 'Roble', 'Nube', 'Pino', 'Cobre'];
const SIGNOS = ['!', '#', '*', '@', '-', '.'];

/*
 * El acceso a una trampa dentro del mundo: con qué usuario y clave la abre lo
 * que las demás dejan ver. Estable para la trampa (semilla + id). Las de SSH
 * entran como quien administra; una base con usuario cebo, con ese usuario.
 */
export function credencialDe(o: {
	id: string;
	modulo: string;
	parametros?: Record<string, unknown>;
	semilla: string;
}): Acceso {
	const b = flujo(o.semilla, `acceso:${o.id}`);
	const [clase] = claseDe(o.modulo);
	const cebo = o.parametros?.usuarioCebo;
	const usuario =
		typeof cebo === 'string' && /^[a-z0-9._]{1,32}$/i.test(cebo)
			? cebo
			: clase === 'ssh' || clase === 'rdp'
				? personas(o.semilla)[0].usuario
				: (USUARIOS_CLASE[clase] ?? 'svc_' + claseDe(o.modulo)[1]);
	const palabra = PALABRAS[b[0] % PALABRAS.length] + PALABRAS[b[1] % PALABRAS.length];
	const numero = String(1000 + (((b[2] << 8) | b[3]) % 9000));
	return { usuario, clave: `${palabra}${numero}${SIGNOS[b[4] % SIGNOS.length]}` };
}

/* La clase y el rol de un módulo; uno que no está en la tabla, por su nombre. */
export function claseDe(modulo: string): [string, string] {
	const c = CLASES[modulo];
	if (c) return c;
	const rol = modulo.replace(/[^a-z0-9]/g, '').slice(0, 6) || 'srv';
	return ['otro', rol];
}

/*
 * El mundo para la trampa `propia`: las demás del sensor como equipos, con un
 * nombre de la red de la empresa que no se repite.
 */
export function construirMundo(o: {
	propia: string;
	dominio: string | null;
	semilla: string;
	perimetro: boolean;
	migas: (Miga & { id: string })[];
	/* El módulo y los parámetros de cada trampa del sensor (para su acceso). */
	trampas?: Map<string, { modulo: string; parametros: Record<string, unknown> }>;
}): Mundo {
	const real = !o.perimetro && o.dominio ? o.dominio : null;
	const dominio = real ?? DOMINIO_NEUTRO;
	const empresa = real ? capitalizar(prefijoDe(real)) : '';
	const usados = new Set<string>();
	const equipos: Equipo[] = [];
	/* Todas en el mismo orden para todas las trampas: así el nombre de cada equipo es el mismo en todas. */
	for (const m of [...o.migas].sort((a, b) => a.id.localeCompare(b.id))) {
		if (!migaValida(m)) continue;
		const [clase, rol] = claseDe(m.modulo);
		const nombre = proponer(`host:${rol}`, dominio, { semilla: o.semilla, usados }) ?? rol;
		usados.add(nombre.toLowerCase());
		if (m.id === o.propia) continue;
		const acceso = credencialDe({
			id: m.id,
			modulo: m.modulo,
			parametros: o.trampas?.get(m.id)?.parametros,
			semilla: o.semilla
		});
		if (equipos.length < MAX_MIGAS)
			equipos.push({ clase, nombre, direccion: m.direccion, puerto: m.puerto, ...acceso });
	}
	const propia = o.trampas?.get(o.propia);
	const acceso = credencialDe({
		id: o.propia,
		modulo: propia?.modulo ?? o.migas.find((m) => m.id === o.propia)?.modulo ?? 'otro',
		parametros: propia?.parametros,
		semilla: o.semilla
	});
	return { dominio, empresa, personas: personas(o.semilla), equipos, acceso };
}

function capitalizar(s: string): string {
	return s ? s[0].toUpperCase() + s.slice(1) : s;
}

/* El texto de ${sd.mundo}: la forma cerrada que el sensor deja pasar. */
export function textoMundo(m: Mundo): string {
	const p = m.personas.map((x) => `${x.usuario}/${x.nombre}`).join(',');
	const h = m.equipos
		.map((x) => `${x.clase}/${x.nombre}/${x.direccion}/${x.puerto}/${x.usuario}/${x.clave}`)
		.join(',');
	return `d=${m.dominio};e=${m.empresa};p=${p};h=${h};a=${m.acceso.usuario}/${m.acceso.clave}`;
}

/* La misma forma que comprueba el sensor (despliegue.go, esMundo). */
const RE_DOMINIO = /^[a-z0-9.-]{1,253}$/;
const RE_EMPRESA = /^[A-Za-z0-9 -]{0,63}$/;
const RE_PERSONA = /^[a-z0-9.]{1,32}\/[A-Za-z ]{1,63}$/;
const ACCESO = '[A-Za-z0-9._-]{1,32}\\/[A-Za-z0-9!#*@._-]{1,40}';
const RE_ACCESO = new RegExp(`^${ACCESO}$`);
const RE_EQUIPO = new RegExp(
	`^[a-z]{1,12}\\/[A-Za-z0-9-]{1,63}\\/[0-9A-Fa-f.:]{2,45}\\/[0-9]{1,5}\\/${ACCESO}$`
);

export function mundoValido(t: string): boolean {
	if (t.length > 2048) return false;
	const partes = t.split(';');
	if (partes.length !== 5) return false;
	const [d, e, p, h, a] = partes;
	if (
		!d.startsWith('d=') ||
		!e.startsWith('e=') ||
		!p.startsWith('p=') ||
		!h.startsWith('h=') ||
		!a.startsWith('a=')
	)
		return false;
	const lista = (s: string) => (s === '' ? [] : s.split(','));
	const ps = lista(p.slice(2));
	const hs = lista(h.slice(2));
	return (
		RE_DOMINIO.test(d.slice(2)) &&
		RE_EMPRESA.test(e.slice(2)) &&
		ps.length >= 1 &&
		ps.length <= MAX_PERSONAS &&
		ps.every((x) => RE_PERSONA.test(x)) &&
		hs.length <= MAX_MIGAS &&
		hs.every((x) => RE_EQUIPO.test(x)) &&
		RE_ACCESO.test(a.slice(2))
	);
}

/*
 * Si un evento usa la credencial del mundo de su trampa: el usuario (y la clave,
 * si la trampa la ve en claro) que las demás trampas del sensor dejan ver.
 */
export function usaCredencialDelMundo(
	acceso: Acceso,
	usuario: string | null | undefined,
	clave: string | null | undefined
): boolean {
	if (!usuario || usuario.toLowerCase() !== acceso.usuario.toLowerCase()) return false;
	return clave === null || clave === undefined || clave === '' || clave === acceso.clave;
}

/* La alerta de un paso de la cadena: qué trampa abrió con lo que vio en otra. */
export function alertaCadena(paso: number): string {
	return `Chain step ${paso}: used an access that other decoys of this sensor leave visible (a .env, a script, a shell history)`;
}

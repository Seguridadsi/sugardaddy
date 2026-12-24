// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El instalador verificado (docs/diseno/instalador-verificado.md, SUP-7).
 *
 * Una versión firmada trae, además de lo de siempre, todo lo que ejecuta como root la
 * máquina del cliente al instalar:
 *
 * - `etapa1`: el guion que el cliente descarga y ejecuta. Es estático (el mismo para todos),
 *   lleva grabadas las claves de publicación y va firmado aparte con la clave de Cloud, para
 *   comprobarlo con openssl antes de ejecutarlo.
 * - `ficheros`: instalar.sh, copia.sh y restaurar.sh de esa versión.
 * - `huellas`: el sha256 de cada pieza que la etapa 1 deja en la máquina, en una sola
 *   cadena `v1;nombre=sha256;…`. La etapa 1 no sabe leer JSON (solo tiene bash y openssl):
 *   comprueba la firma del texto de la versión, saca de él esta cadena y compara con ella lo
 *   que el panel le manda como datos. Así el panel no entrega código: entrega bytes que
 *   tienen que casar con lo firmado.
 *
 * Las piezas que no son ficheros del repositorio (imagenes.env y entorno.txt) se calculan
 * aquí, igual al firmar, al comprobar y al servir.
 */
import { createHash } from 'node:crypto';
import { motivoFirmas, type Firma } from './confianza.ts';
import type { Release } from './index.ts';

export type InstaladorDeVersion = {
	huellas: string;
	ficheros: Record<string, string>;
	etapa1: { texto: string; firmas: Firma[] };
};

/* Los guiones del nodo que viajan en la versión. */
export const FICHEROS_INSTALADOR = ['instalar.sh', 'copia.sh', 'restaurar.sh'] as const;
/* Todo lo que la etapa 1 comprueba contra `huellas`, en este orden. */
export const PIEZAS_INSTALADOR = [
	...FICHEROS_INSTALADOR,
	'compose.yml',
	'Caddyfile',
	'imagenes.env',
	'entorno.txt'
] as const;
export type PiezaInstalador = (typeof PIEZAS_INSTALADOR)[number];

/* Con esto empieza la cadena dentro del texto firmado: la etapa 1 la busca tal cual. */
export const MARCA_HUELLAS = '"huellas":"v1;';
/* Primera línea de la etapa 1: quien la descarga comprueba que es un guion y no otra cosa. */
export const CABECERA_ETAPA1 = '#!/usr/bin/env bash\n# sugardaddy-install 1\n';

const MAX_GUION = 64 * 1024;
const sha256 = (t: string) => createHash('sha256').update(t).digest('hex');

/*
 * Las piezas de una versión, con su contenido exacto, o null si la versión no trae con qué
 * instalar (sin instalador, sin configuración del nodo o sin alguna de sus tres imágenes).
 */
export function piezasInstalador(r: Release): Record<PiezaInstalador, string> | null {
	const i = r.instalador;
	const nodo = r.nodo;
	if (!i || !nodo || !r.actualizador || !r.servicios?.consola || !r.servicios?.sensor) return null;
	for (const f of FICHEROS_INSTALADOR) if (typeof i.ficheros?.[f] !== 'string') return null;
	if (typeof nodo.ficheros?.['compose.yml'] !== 'string') return null;
	if (typeof nodo.ficheros?.Caddyfile !== 'string') return null;
	return {
		'instalar.sh': i.ficheros['instalar.sh'],
		'copia.sh': i.ficheros['copia.sh'],
		'restaurar.sh': i.ficheros['restaurar.sh'],
		'compose.yml': nodo.ficheros['compose.yml'],
		Caddyfile: nodo.ficheros.Caddyfile,
		/* Lo que instalar.sh copia a versiones.env: la versión y sus imágenes, por digest. */
		'imagenes.env':
			[
				`SUGARDADDY_VERSION=${r.version}`,
				`CONSOLA_IMAGEN=${r.servicios.consola}`,
				`SENSOR_IMAGEN=${r.servicios.sensor}`,
				`ACTUALIZADOR_IMAGEN=${r.actualizador}`
			].join('\n') + '\n',
		/* Las variables nuevas de .env: las fijas, y las que la etapa 1 genera en la máquina. */
		'entorno.txt': [
			...Object.entries(nodo.entorno?.nuevas ?? {}).map(([k, v]) => `nueva ${k}=${v}\n`),
			...(nodo.entorno?.generar ?? []).map((k) => `generar ${k}\n`)
		].join('')
	};
}

/* La cadena `huellas` de unas piezas. */
export const huellasDe = (piezas: Record<PiezaInstalador, string>) =>
	'v1;' + PIEZAS_INSTALADOR.map((n) => `${n}=${sha256(piezas[n])}`).join(';');

/* sha256 de la etapa 1: lo que va fijado en la línea de instalación. */
export const huellaEtapa1 = (texto: string) => sha256(texto);

/*
 * Qué falla en el instalador de una versión, o null. `textoFirmado` es el texto exacto de
 * la versión: la marca de las huellas tiene que salir en él una sola vez, porque la etapa 1
 * la busca sin entender JSON.
 */
export function motivoInstalador(r: Release, textoFirmado: string): string | null {
	const i = r.instalador as InstaladorDeVersion | undefined;
	if (i === undefined) return null;
	if (!i || typeof i !== 'object' || typeof i.huellas !== 'string' || !i.ficheros || !i.etapa1)
		return 'malformed installer';
	const nombres = Object.keys(i.ficheros);
	if (
		nombres.length !== FICHEROS_INSTALADOR.length ||
		FICHEROS_INSTALADOR.some((f) => !nombres.includes(f))
	)
		return 'the installer does not bring exactly its three scripts';
	for (const f of FICHEROS_INSTALADOR) {
		const t = i.ficheros[f];
		if (typeof t !== 'string' || !t.startsWith('#!') || Buffer.byteLength(t) > MAX_GUION)
			return `installer: ${f} is not a script or exceeds 64 KB`;
	}
	const e = i.etapa1;
	if (
		typeof e !== 'object' ||
		typeof e.texto !== 'string' ||
		!e.texto.startsWith(CABECERA_ETAPA1) ||
		Buffer.byteLength(e.texto) > MAX_GUION
	)
		return 'installer: the first stage is not a script or exceeds 64 KB';
	if (!Array.isArray(e.firmas) || motivoFirmas(e.firmas))
		return 'installer: malformed first stage signatures';
	const piezas = piezasInstalador(r);
	if (!piezas) return 'a version with an installer must include the node configuration';
	if (i.huellas !== huellasDe(piezas)) return 'the installer fingerprints do not match its files';
	if (textoFirmado.split(MARCA_HUELLAS).length !== 2)
		return 'the installer fingerprints must appear exactly once in the signed text';
	return null;
}

/* ---------- el instalador del sensor remoto ---------- */

/*
 * Un sensor en otra máquina se instala con la misma etapa 1, en su modo de sensor
 * (docs/diseno/instalador-verificado.md, «Sensor remoto»). Su guion (instalar.sh de
 * despliegue/sensor-remoto) y su compose van con sus huellas en un campo aparte, que
 * los nodos y paneles anteriores ignoran: `instalador` no puede llevar un fichero más
 * sin que lo rechacen. La etapa 1 busca la cadena por su marca, como la del nodo; las
 * imágenes salen de imagenes.env, que ya va en las huellas del nodo.
 */
export type InstaladorSensorDeVersion = {
	huellasSensor: string;
	ficheros: { 'instalar.sh': string };
};
export const PIEZAS_INSTALADOR_SENSOR = ['instalar.sh', 'compose.yml'] as const;
export const MARCA_HUELLAS_SENSOR = '"huellasSensor":"v1;';

export function piezasInstaladorSensor(
	r: Release
): Record<(typeof PIEZAS_INSTALADOR_SENSOR)[number], string> | null {
	const guion = r.instaladorSensor?.ficheros?.['instalar.sh'];
	const compose = r.sensorRemoto?.ficheros?.['compose.yml'];
	if (typeof guion !== 'string' || typeof compose !== 'string') return null;
	return { 'instalar.sh': guion, 'compose.yml': compose };
}

export const huellasSensorDe = (
	piezas: Record<(typeof PIEZAS_INSTALADOR_SENSOR)[number], string>
) => 'v1;' + PIEZAS_INSTALADOR_SENSOR.map((n) => `${n}=${sha256(piezas[n])}`).join(';');

/* Qué falla en el instalador del sensor de una versión, o null. */
export function motivoInstaladorSensor(r: Release, textoFirmado: string): string | null {
	const i = r.instaladorSensor as InstaladorSensorDeVersion | undefined;
	if (i === undefined) return null;
	if (!i || typeof i !== 'object' || typeof i.huellasSensor !== 'string' || !i.ficheros)
		return 'malformed sensor installer';
	if (Object.keys(i.ficheros).join() !== 'instalar.sh')
		return 'the sensor installer brings one script';
	const t = i.ficheros['instalar.sh'];
	if (typeof t !== 'string' || !t.startsWith('#!') || Buffer.byteLength(t) > MAX_GUION)
		return 'sensor installer: instalar.sh is not a script or exceeds 64 KB';
	if (!r.instalador) return 'a sensor installer needs the first stage of the node installer';
	const piezas = piezasInstaladorSensor(r);
	if (!piezas)
		return 'a version with a sensor installer must include the remote sensor configuration';
	if (i.huellasSensor !== huellasSensorDe(piezas))
		return 'the sensor installer fingerprints do not match its files';
	if (textoFirmado.split(MARCA_HUELLAS_SENSOR).length !== 2)
		return 'the sensor installer fingerprints must appear exactly once in the signed text';
	return null;
}

/* ---------- las claves grabadas en la etapa 1 ---------- */

const LINEA_CLAVES = /^SD_CLAVES='([^'\n]*)'$/m;
const LINEA_LEGADO = /^SD_LEGADO='([^'\n]*)'$/m;
const LINEA_RAIZ = /^SD_RAIZ='([^'\n]*)'$/m;
/* El ancla de la raíz de firma: "<umbral>:<pública>,<pública>" (raiz.ts), en el alfabeto del .env. */
const FORMA_ANCLA = /^[0-9]+:[A-Za-z0-9+/=,]+$/;
/* Lo que un nodo Cloud necesita: sus versiones, sus licencias y las delegaciones. */
const USOS_CLOUD = ['cloud', 'licencias', 'delegaciones'];

/* Las claves que lleva grabadas una etapa 1, o null si no tiene el bloque. */
export function clavesDeEtapa1(texto: string): { claves: string; legado: string } | null {
	const c = LINEA_CLAVES.exec(texto);
	const l = LINEA_LEGADO.exec(texto);
	return c && l ? { claves: c[1], legado: l[1] } : null;
}

/* El ancla de la raíz que lleva grabada una etapa 1: '' si no la tiene (o aún no hubo ceremonia). */
export const anclaDeEtapa1 = (texto: string) => LINEA_RAIZ.exec(texto)?.[1] ?? '';

/* De una lista PUBLICACION_CLAVES, las de un nodo Cloud (sin las de Community). */
export const clavesDeCloud = (claves: string) =>
	claves
		.split(',')
		.map((k) => k.trim())
		.filter((k) => USOS_CLOUD.includes(k.split(':')[0]))
		.join(',');

/*
 * La etapa 1 con esas claves grabadas: `claves` en el formato de PUBLICACION_CLAVES (se
 * quedan solo las de Cloud) y la de legado, o vacía si está retirada. El resto del guion no
 * se toca: el mismo texto con las mismas claves da siempre la misma huella.
 */
export function sellarEtapa1(
	texto: string,
	claves: string,
	legado: string,
	/* El ancla de la raíz; sin darla, la que lleve el guion no se toca. */
	raiz?: string
): string {
	if (!clavesDeEtapa1(texto)) throw new Error('la etapa 1 no tiene el bloque de claves');
	const deCloud = clavesDeCloud(claves);
	const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
	for (const k of deCloud ? deCloud.split(',') : [])
		if (!B64.test(k.slice(k.indexOf(':') + 1))) throw new Error('clave de publicación mal formada');
	if (legado && !B64.test(legado)) throw new Error('clave de legado mal formada');
	if (!deCloud.split(',').some((k) => k.startsWith('cloud:')) && !legado)
		throw new Error('sin clave de Cloud ni de legado, la etapa 1 no podría comprobar nada');
	let r = texto
		.replace(LINEA_CLAVES, `SD_CLAVES='${deCloud}'`)
		.replace(LINEA_LEGADO, `SD_LEGADO='${legado}'`);
	if (raiz !== undefined) {
		if (raiz && !FORMA_ANCLA.test(raiz)) throw new Error('ancla de la raíz mal formada');
		if (!LINEA_RAIZ.test(r)) throw new Error('la etapa 1 no tiene la línea SD_RAIZ');
		r = r.replace(LINEA_RAIZ, `SD_RAIZ='${raiz}'`);
	}
	return r;
}

/* ---------- la versión mínima grabada en la etapa 1 (V15) ---------- */

/*
 * La etapa 1 rechaza cualquier versión firmada por debajo de la que lleva grabada en
 * SD_VERSION_MINIMA: un panel tomado no puede hacer que una máquina nueva instale una versión
 * vieja con fallos ya arreglados. La sube la publicación (herramientas/etapa1.ts suelo).
 */
const LINEA_SUELO = /^SD_VERSION_MINIMA='([^'\n]*)'$/m;
const FORMA_VERSION = /^\d{1,9}\.\d{1,9}\.\d{1,9}$/;

/* La versión mínima que lleva grabada una etapa 1, o null si no tiene la línea o está mal formada. */
export function sueloDeEtapa1(texto: string): string | null {
	const m = LINEA_SUELO.exec(texto);
	return m && FORMA_VERSION.test(m[1]) ? m[1] : null;
}

/* La etapa 1 con otra versión mínima grabada. El resto del guion no se toca. */
export function conSueloEtapa1(texto: string, version: string): string {
	if (!LINEA_SUELO.test(texto)) throw new Error('la etapa 1 no tiene la línea SD_VERSION_MINIMA');
	if (!FORMA_VERSION.test(version)) throw new Error(`versión mínima mal formada: ${version}`);
	return texto.replace(LINEA_SUELO, `SD_VERSION_MINIMA='${version}'`);
}

/*
 * Una firma como la quiere `openssl` en un fichero aparte: la de Ed25519, tal cual (64
 * bytes); la de ECDSA P-256, que aquí va en r||s, en DER. null si no es una firma de 64
 * bytes de una de esas dos clases de clave.
 */
export function firmaParaOpenssl(publicaB64: string, firmaB64: string): Buffer | null {
	const f = Buffer.from(firmaB64, 'base64');
	if (f.length !== 64) return null;
	if (publicaB64.startsWith('MCowBQYDK2VwAyEA')) return f;
	if (!publicaB64.startsWith('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE')) return null;
	const entero = (b: Buffer) => {
		let i = 0;
		while (i < b.length - 1 && b[i] === 0) i++;
		let v = b.subarray(i);
		if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
		return Buffer.concat([Buffer.from([2, v.length]), v]);
	};
	const cuerpo = Buffer.concat([entero(f.subarray(0, 32)), entero(f.subarray(32))]);
	return Buffer.concat([Buffer.from([0x30, cuerpo.length]), cuerpo]);
}

/*
 * ---------- La versión para los nodos (0.32.1) ----------
 *
 * El actualizador de un nodo pasa la versión firmada al auxiliar que la aplica en una
 * variable de entorno, en base64, y Linux no deja pasar una de más de 128 KB
 * (MAX_ARG_STRLEN): el auxiliar no arranca. Con el instalador dentro (la 0.30.1 ya medía
 * 108 KB) ningún nodo podía subir. Los actualizadores de la 0.32.1 la parten en trozos,
 * pero los que ya están en los nodos son los que lanzan el auxiliar de la versión nueva.
 *
 * Por eso cada versión con instalador se firma dos veces: la completa, para instalar desde
 * cero (la primera etapa, el panel, el sensor remoto), y esta, sin lo que solo sirve para
 * instalar, que es la que el panel da a los nodos. Las dos van al registro de transparencia.
 */
export const CAMPOS_SOLO_INSTALACION = ['instalador', 'instaladorSensor'] as const;

export function releaseParaNodos(r: Release): Release {
	const copia = { ...r };
	for (const c of CAMPOS_SOLO_INSTALACION) delete copia[c];
	return copia;
}

/*
 * Lo más que puede medir la versión firmada que reciben los nodos, como la escribe el
 * actualizador (Go): en base64 y tras «APLICAR_VERSION=» tiene que quedar por debajo de
 * 128 KB, con margen.
 */
export const MAX_VERSION_NODOS = 90 * 1024;

/* Lo que mide en JSON como la escribe Go: escapa <, >, &, U+2028 y U+2029 como \u00XX. */
export function tamanoParaNodos(f: { release: string; firma: string; firmas?: Firma[] }) {
	const t = JSON.stringify({
		release: f.release,
		firma: f.firma,
		...(f.firmas ? { firmas: f.firmas } : {})
	});
	let n = Buffer.byteLength(t, 'utf8');
	for (const c of t) if (c === '<' || c === '>' || c === '&' || c === ' ' || c === ' ') n += 5;
	return n;
}

/*
 * Lo que se reserva para las firmas al medir antes de firmar: hoy son unos 400 bytes (la
 * principal y dos más); con esto caben ocho.
 */
export const RESERVA_FIRMAS_NODOS = 2048;

/*
 * Las listas seccomp que caben en la versión para los nodos (0.33.19). Cada trampa con lista
 * suma medio KB y la 0.33.18, con 69, medía 102 KB: no se pudo firmar. Una trampa sin lista
 * va con el perfil común (aislamiento-trampas.md §4c), así que se dejan fuera las que no
 * caben, en este orden de preferencia: primero se conservan las que ya la llevaban en la
 * versión anterior (ninguna trampa pierde la suya), luego las que no son la lista más
 * repetida (programas de terceros, con llamadas propias) y al final el resto; dentro de cada
 * grupo, por nombre. Devuelve la versión con las que caben y los módulos que se quedan sin ella.
 */
export function recortarSeccomp(
	r: Release,
	anteriores: ReadonlySet<string> = new Set(),
	max: number = MAX_VERSION_NODOS - RESERVA_FIRMAS_NODOS
): { release: Release; fuera: string[] } {
	const mide = (x: Release) =>
		tamanoParaNodos({ release: JSON.stringify(releaseParaNodos(x)), firma: '' });
	if (!r.seccomp || mide(r) <= max) return { release: r, fuera: [] };
	const veces = new Map<string, number>();
	const clave = (m: string) => JSON.stringify(r.seccomp![m]);
	for (const m of Object.keys(r.seccomp)) veces.set(clave(m), (veces.get(clave(m)) ?? 0) + 1);
	const masRepetida = Math.max(...veces.values());
	const grupo = (m: string) =>
		anteriores.has(m) ? 0 : masRepetida > 1 && veces.get(clave(m)) === masRepetida ? 2 : 1;
	const orden = Object.keys(r.seccomp).sort(
		(a, b) => grupo(a) - grupo(b) || (a < b ? -1 : a > b ? 1 : 0)
	);
	const con = (n: number): Release => {
		const dentro = new Set(orden.slice(0, n));
		const seccomp = Object.fromEntries(
			Object.entries(r.seccomp!).filter(([m]) => dentro.has(m))
		) as NonNullable<Release['seccomp']>;
		const copia = { ...r };
		if (n > 0) copia.seccomp = seccomp;
		else delete copia.seccomp;
		return copia;
	};
	/* Cada lista suma: el mayor número que cabe, por bisección. */
	let cabe = 0;
	let no = orden.length;
	while (no - cabe > 1) {
		const medio = (cabe + no) >> 1;
		if (mide(con(medio)) <= max) cabe = medio;
		else no = medio;
	}
	return { release: con(cabe), fuera: orden.slice(cabe).sort() };
}

/*
 * Que la versión para los nodos sea la completa sin lo de instalar, byte a byte como la
 * hace publicacion.ts. null si lo es; si no, el motivo.
 */
export function motivoVersionNodos(completa: Release, nodos: Release): string | null {
	if (JSON.stringify(nodos) !== JSON.stringify(releaseParaNodos(completa)))
		return 'the version for nodes is not the full version without its installer';
	return null;
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La CA propia del nodo (docs/diseno/ca-nodo.md).
 *
 * La consola no tiene el socket de Docker: lo que pasa en la máquina lo hace
 * el actualizador. Él cuenta aquí en qué CA está el HTTPS de la consola y, en
 * un nodo instalado antes de la propia, cuál ha preparado. El administrador la
 * instala en los equipos y confirma; el actualizador lo recoge, cambia y
 * cuenta cómo ha ido. Todo vive en el ajuste «ca-nodo».
 */
import { X509Certificate, createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { readFileSync } from 'node:fs';
import { and, eq, isNull, ne, or } from 'drizzle-orm';
import { env } from '#lib/server/entorno.ts';
import { db, schema as s } from './db';

/* caddy: la CA de Caddy de antes; propia: la del nodo; ficheros: el certificado de la empresa. */
export type ModoCa = 'caddy' | 'propia' | 'ficheros';

export type ResultadoCambio = {
	estado: 'aplicada' | 'fallida';
	detalle: string;
	huella: string | null;
	cuando: string;
	/* Copias de las que se quitó la CA vieja, y las que no se pudieron leer. */
	limpias: number;
	ilegibles: string[];
};

export type EstadoCa = {
	modo: ModoCa;
	/* La raíz: la preparada (modo caddy) o la que usa (propia). Pública. */
	raiz: string | null;
	huella: string | null;
	direccion: string | null;
	/* Lo que no va bien en el nodo (la CA no se lee, no cubre la dirección…). */
	error: string | null;
	/* Cuándo informó el actualizador por última vez. */
	informado: string;
	/* El administrador confirmó que esta raíz ya está en los equipos. */
	aprobada: { huella: string; quien: string; cuando: string } | null;
	resultado: ResultadoCambio | null;
	/* La raíz de Caddy de antes, para decir cuál quitar de los equipos tras el cambio. */
	anterior?: { huella: string; nombre: string } | null;
};

const CLAVE = 'ca-nodo';
const MAX_DETALLE = 1000;

/* Un único certificado de CA en PEM, recodificado; null si no lo es. */
export function certificadoDeCA(pem: unknown): string | null {
	if (typeof pem !== 'string' || pem.length > 16_000) return null;
	const bloques = pem.match(
		/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g
	);
	if (bloques?.length !== 1) return null;
	try {
		const c = new X509Certificate(bloques[0]);
		return c.ca ? c.toString() : null;
	} catch {
		return null;
	}
}

/*
 * Si la raíz lleva nameConstraints marcados como críticos (OID 2.5.29.30 seguido
 * del BOOLEAN TRUE de «critical»). La raíz propia del nodo los lleva siempre
 * (sensor/internal/canodo): una sin ellos, que vale para cualquier sitio, no se
 * ofrece para instalar en los equipos (auditoría del 2026-11-14, defensa en
 * profundidad frente a un actualizador o una versión defectuosos).
 */
const OID_NAME_CONSTRAINTS = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x1e]);
export function conRestriccionesCriticas(pem: string | null): boolean {
	if (!pem) return false;
	try {
		const der = new X509Certificate(pem).raw;
		for (let i = der.indexOf(OID_NAME_CONSTRAINTS); i >= 0;) {
			const j = i + OID_NAME_CONSTRAINTS.length;
			if (der[j] === 0x01 && der[j + 1] === 0x01 && der[j + 2] === 0xff) return true;
			i = der.indexOf(OID_NAME_CONSTRAINTS, i + 1);
		}
		return false;
	} catch {
		return false;
	}
}

/*
 * Si los nameConstraints de la raíz dejan firmar un certificado para la dirección de la
 * consola: el mismo criterio que `ca.Cubre` del actualizador (sensor/internal/canodo), que
 * firma una hoja con la intermedia y la verifica con Go. Aquí no está la intermedia, así
 * que se miran las restricciones de la raíz como lo hace la verificación (RFC 5280): una
 * dirección del tipo que sea (nombre o IP) no puede caer en ninguna excluida y, si hay
 * permitidas de su tipo, tiene que caer en una. Un nombre DNS cubre sus subdominios.
 */
export function cubreDireccion(pem: string | null, direccion: string | null): boolean {
	if (!pem || !direccion) return false;
	const d = direccionConsola(direccion);
	if (!d) return false;
	let nc: { permitidas: Subarbol[]; excluidas: Subarbol[] } | null;
	try {
		nc = leerRestricciones(new X509Certificate(pem).raw);
	} catch {
		return false;
	}
	if (!nc) return false;
	const delTipo = (l: Subarbol[]) => l.filter((x) => x.tipo === d.tipo);
	const casa = (x: Subarbol) =>
		d.tipo === 'dns'
			? x.tipo === 'dns' && casaNombre(d.nombre, x.nombre)
			: x.tipo === 'ip' && casaIp(d.ip, x.ip);
	if (delTipo(nc.excluidas).some(casa)) return false;
	const permitidas = delTipo(nc.permitidas);
	return !permitidas.length || permitidas.some(casa);
}

export const NO_CUBRE = (direccion: string | null) =>
	`the prepared root does not cover the console address${direccion ? ` ${direccion}` : ''}, so it is not offered for installation. Run the installer again with the right address`;

type Subarbol =
	{ tipo: 'dns'; nombre: string; ip?: never } | { tipo: 'ip'; ip: Buffer; nombre?: never };
type Direccion =
	{ tipo: 'dns'; nombre: string; ip?: never } | { tipo: 'ip'; ip: Buffer; nombre?: never };

/* Como `direccion` en canodo.go: una IP (la v4 dentro de una v6 cuenta como v4) o un nombre. */
const NOMBRE_VALIDO = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;
function direccionConsola(texto: string): Direccion | null {
	const t = texto.trim();
	const ip = bytesDeIp(t);
	if (ip) return { tipo: 'ip', ip };
	const n = t.toLowerCase().replace(/\.$/, '');
	return n.length && n.length <= 253 && NOMBRE_VALIDO.test(n) ? { tipo: 'dns', nombre: n } : null;
}

function bytesDeIp(t: string): Buffer | null {
	const v = isIP(t);
	if (v === 4) return Buffer.from(t.split('.').map(Number));
	if (v !== 6) return null;
	let texto = t;
	let cola: number[] = [];
	const v4 = texto.match(/:(\d+\.\d+\.\d+\.\d+)$/);
	if (v4) {
		const b = v4[1].split('.').map(Number);
		cola = [(b[0] << 8) | b[1], (b[2] << 8) | b[3]];
		texto = texto.slice(0, -v4[1].length) + '0';
	}
	const [izq, der] = texto.split('::');
	const grupos = (x: string | undefined) => (x ? x.split(':').map((g) => parseInt(g, 16)) : []);
	const a = grupos(izq);
	const b = der === undefined ? [] : grupos(der);
	if (cola.length) b.length ? b.splice(-1, 1, ...cola) : a.splice(-1, 1, ...cola);
	const todos = der === undefined ? a : [...a, ...Array(8 - a.length - b.length).fill(0), ...b];
	if (todos.length !== 8) return null;
	const buf = Buffer.alloc(16);
	todos.forEach((g, i) => buf.writeUInt16BE(g, i * 2));
	/* ::ffff:a.b.c.d es una v4, como net.IP.To4 en Go. */
	return buf.subarray(0, 10).every((x) => x === 0) && buf[10] === 0xff && buf[11] === 0xff
		? buf.subarray(12)
		: buf;
}

/* Como matchDomainConstraint de Go: «.x» solo subdominios; «x», x y sus subdominios. */
function casaNombre(nombre: string, restriccion: string): boolean {
	const r = restriccion.toLowerCase();
	if (!r) return true;
	if (r.startsWith('.')) return nombre.endsWith(r) && nombre.length > r.length;
	return nombre === r || nombre.endsWith(`.${r}`);
}

/* La restricción de IP es dirección ‖ máscara, de la misma familia. */
function casaIp(ip: Buffer, restriccion: Buffer): boolean {
	if (restriccion.length !== ip.length * 2) return false;
	for (let i = 0; i < ip.length; i++) {
		const m = restriccion[ip.length + i];
		if ((ip[i] & m) !== (restriccion[i] & m)) return false;
	}
	return true;
}

/* Un TLV de DER: etiqueta, dónde empieza el contenido y dónde acaba. */
function tlv(b: Buffer, i: number, fin = b.length) {
	if (i + 2 > fin) throw new Error('DER truncated');
	const etiqueta = b[i];
	let largo = b[i + 1];
	let inicio = i + 2;
	if (largo & 0x80) {
		const n = largo & 0x7f;
		if (n < 1 || n > 4 || inicio + n > fin) throw new Error('DER length');
		largo = 0;
		for (let k = 0; k < n; k++) largo = largo * 256 + b[inicio + k];
		inicio += n;
	}
	if (inicio + largo > fin) throw new Error('DER truncated');
	return { etiqueta, inicio, fin: inicio + largo };
}

const hijos = (b: Buffer, desde: number, hasta: number) => {
	const l: ReturnType<typeof tlv>[] = [];
	for (let i = desde; i < hasta;) {
		const t = tlv(b, i, hasta);
		l.push(t);
		i = t.fin;
	}
	return l;
};

/*
 * Los subárboles de nameConstraints de un certificado (null si no los tiene): de los
 * dNSName ([2]) y los iPAddress ([7]). Los demás tipos no limitan una dirección de
 * consola y se ignoran, como hace Go con un nombre o una IP.
 */
function leerRestricciones(der: Buffer): { permitidas: Subarbol[]; excluidas: Subarbol[] } | null {
	/* Certificate → TBSCertificate → [3] extensions → SEQUENCE OF Extension. */
	const cert = tlv(der, 0);
	const tbs = tlv(der, cert.inicio, cert.fin);
	const ext = hijos(der, tbs.inicio, tbs.fin).find((t) => t.etiqueta === 0xa3);
	if (!ext) return null;
	const lista = tlv(der, ext.inicio, ext.fin);
	for (const e of hijos(der, lista.inicio, lista.fin)) {
		const [oid, ...resto] = hijos(der, e.inicio, e.fin);
		if (
			oid.etiqueta !== 0x06 ||
			!der.subarray(oid.inicio - 2, oid.fin).equals(OID_NAME_CONSTRAINTS)
		)
			continue;
		const valor = resto.find((t) => t.etiqueta === 0x04);
		if (!valor) return null;
		const nc = tlv(der, valor.inicio, valor.fin);
		const r = { permitidas: [] as Subarbol[], excluidas: [] as Subarbol[] };
		for (const grupo of hijos(der, nc.inicio, nc.fin)) {
			const destino =
				grupo.etiqueta === 0xa0 ? r.permitidas : grupo.etiqueta === 0xa1 ? r.excluidas : null;
			if (!destino) continue;
			for (const sub of hijos(der, grupo.inicio, grupo.fin)) {
				const [nombre] = hijos(der, sub.inicio, sub.fin);
				if (!nombre) continue;
				const contenido = der.subarray(nombre.inicio, nombre.fin);
				if (nombre.etiqueta === 0x82)
					destino.push({ tipo: 'dns', nombre: contenido.toString('ascii') });
				else if (nombre.etiqueta === 0x87) destino.push({ tipo: 'ip', ip: Buffer.from(contenido) });
			}
		}
		return r;
	}
	return null;
}

export const SIN_RESTRICCIONES =
	'the prepared root has no critical name constraints, so it would be valid for any website: it is not offered for installation. Update the node and let it prepare the root again';

/* El nombre con el que sale en el almacén de certificados de los equipos (su CN). */
export function nombreDe(pem: string | null): string {
	if (!pem) return '';
	try {
		const sujeto = new X509Certificate(pem).subject;
		return sujeto.match(/^CN=(.*)$/m)?.[1] ?? sujeto.replace(/\n/g, ', ');
	} catch {
		return '';
	}
}

/* La huella SHA-256 como la enseñan openssl, Windows y el instalador (AA:BB:…). */
export function huellaDe(pem: string | null): string | null {
	if (!pem) return null;
	try {
		return new X509Certificate(pem).fingerprint256;
	} catch {
		return null;
	}
}

const limpiaHuella = (h: string) => h.replace(/[^0-9a-f]/gi, '').toUpperCase();
export const mismaHuella = (a: string | null | undefined, b: string | null | undefined) =>
	!!a && !!b && limpiaHuella(a).length === 64 && limpiaHuella(a) === limpiaHuella(b);

export async function leerCaNodo(): Promise<EstadoCa | null> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	return (f?.valor as EstadoCa | undefined) ?? null;
}

/* La raíz que usa hoy el HTTPS de la consola: la del fichero que montan el instalador y el actualizador. */
export function raizActiva(): string | null {
	if (env.TLS_MODO === 'ficheros') return null;
	try {
		return certificadoDeCA(readFileSync(env.CA_RAIZ ?? '', 'utf8'));
	} catch {
		return null;
	}
}

/*
 * Cambia el ajuste a partir de lo que hay en la base, con la fila bloqueada:
 * el informe del actualizador y la confirmación del administrador pueden
 * llegar a la vez. null si no había nada que cambiar.
 */
async function cambiar(
	nuevo: (antes: EstadoCa | null) => EstadoCa | null,
	auditoria?: { quien: string; accion: string; detalle: Record<string, unknown> }[]
): Promise<EstadoCa | null> {
	return db.transaction(async (tx) => {
		const [f] = await tx.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE)).for('update');
		const antes = (f?.valor as EstadoCa | undefined) ?? null;
		const valor = nuevo(antes);
		if (!valor) return null;
		await tx
			.insert(s.ajustes)
			.values({ clave: CLAVE, valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
		for (const a of auditoria ?? []) await tx.insert(s.auditoria).values(a);
		return valor;
	});
}

const texto = (v: unknown, max = MAX_DETALLE) => (typeof v === 'string' ? v.slice(0, max) : '');

/*
 * Lo que cuenta el actualizador (POST /api/actualizador/ca). false si no se
 * entiende. Una raíz nueva preparada y el resultado de un cambio quedan en la
 * auditoría.
 */
export async function informeDelNodo(b: unknown): Promise<boolean> {
	if (!b || typeof b !== 'object') return false;
	const i = b as Record<string, unknown>;
	if (!['caddy', 'propia', 'ficheros'].includes(i.modo as string)) return false;
	const modo = i.modo as ModoCa;
	const raiz = modo === 'ficheros' ? null : certificadoDeCA(i.raiz);
	if (i.raiz && modo !== 'ficheros' && !raiz) return false;
	const huella = huellaDe(raiz);
	let resultado: ResultadoCambio | null = null;
	const r = i.resultado as Record<string, unknown> | undefined;
	if (r && typeof r === 'object') {
		if (r.estado !== 'aplicada' && r.estado !== 'fallida') return false;
		const copias = (r.copias ?? {}) as Record<string, unknown>;
		resultado = {
			estado: r.estado,
			detalle: texto(r.detalle),
			huella: mismaHuella(texto(r.huella, 200), huella) ? huella : null,
			cuando: new Date().toISOString(),
			limpias: Number.isInteger(copias.limpias) ? (copias.limpias as number) : 0,
			ilegibles: Array.isArray(copias.ilegibles)
				? copias.ilegibles
						.filter((x): x is string => typeof x === 'string')
						.slice(0, 50)
						.map((x) => x.slice(0, 120))
				: []
		};
	}
	/*
	 * Una raíz preparada sin restricciones de nombre críticas, o que no cubre la dirección de
	 * la consola, no se ofrece: queda como error del nodo.
	 */
	const direccion = texto(i.direccion, 260) || null;
	const sinRestricciones = modo === 'caddy' && !!raiz && !conRestriccionesCriticas(raiz);
	const noCubre =
		modo === 'caddy' && !!raiz && !sinRestricciones && !cubreDireccion(raiz, direccion);
	const auditoria: { quien: string; accion: string; detalle: Record<string, unknown> }[] = [];
	await cambiar((antes) => {
		let aprobada = antes?.aprobada ?? null;
		if (modo === 'caddy' && huella && antes?.huella !== huella)
			auditoria.push({ quien: 'machine', accion: 'node CA root prepared', detalle: { huella } });
		if (resultado) {
			auditoria.push({
				quien: 'machine',
				accion: resultado.estado === 'aplicada' ? 'node CA switched' : 'node CA switch failed',
				detalle: {
					huella: resultado.huella,
					detalle: resultado.detalle.slice(0, 300),
					...(resultado.ilegibles.length ? { copiasIlegibles: resultado.ilegibles } : {})
				}
			});
			/* Con el resultado, la confirmación ya se ha usado: si falló, hay que volver a darla. */
			aprobada = null;
		}
		/*
		 * Una confirmación de una raíz que el nodo ya no tiene preparada no vale,
		 * ni una que el nodo no puede aplicar ahora (por ejemplo, con una versión
		 * a medias): cuando se arregle, que se vuelva a confirmar.
		 */
		if (
			aprobada &&
			(modo !== 'caddy' ||
				!mismaHuella(aprobada.huella, huella) ||
				texto(i.error) ||
				sinRestricciones ||
				noCubre)
		)
			aprobada = null;
		/* Con la CA de Caddy, la raíz que usa hoy es la que habrá que quitar después. */
		const hoy = modo === 'caddy' ? raizActiva() : null;
		const anterior = hoy
			? { huella: huellaDe(hoy)!, nombre: nombreDe(hoy) }
			: (antes?.anterior ?? null);
		return {
			modo,
			raiz,
			huella,
			direccion,
			error:
				texto(i.error) ||
				(sinRestricciones ? SIN_RESTRICCIONES : noCubre ? NO_CUBRE(direccion) : null),
			informado: new Date().toISOString(),
			aprobada,
			resultado: resultado ?? antes?.resultado ?? null,
			anterior
		};
	}, auditoria);
	return true;
}

/* Lo que pide el actualizador (GET): la huella confirmada, si es la de la raíz que tiene preparada. */
export async function paraElActualizador(): Promise<{ cambiar: string | null }> {
	const e = await leerCaNodo();
	if (e?.modo === 'caddy' && e.aprobada && mismaHuella(e.aprobada.huella, e.huella))
		return { cambiar: e.aprobada.huella };
	return { cambiar: null };
}

/*
 * Las raíces en las que tiene que confiar un sensor remoto, en PEM: la que usa
 * hoy la consola y, mientras hay una preparada, también esa. null con el
 * certificado de la empresa o si aún no hay raíz.
 */
export async function raicesParaSensores(): Promise<string | null> {
	const raices = await raicesConfiadas();
	return raices.length ? raices.map((r) => r.trim()).join('\n') + '\n' : null;
}

/*
 * Las raíces de hoy y, mientras hay una preparada, también esa, en PEM. Vacío con
 * el certificado de la empresa o si aún no hay raíz. Las usan los sensores remotos
 * y la app móvil (api/movil.ts), que las fijan como anclas de la consola.
 */
export async function raicesConfiadas(): Promise<string[]> {
	const activa = raizActiva();
	if (!activa) return [];
	const e = await leerCaNodo();
	const raices = [activa];
	if (e?.modo === 'caddy' && e.raiz && !mismaHuella(huellaDe(e.raiz), huellaDe(activa)))
		raices.push(e.raiz);
	return raices;
}

/* El certificado en DER y base64 (base64url para un enlace); null si no es un certificado. */
export function derDe(pem: string | null, url = false): string | null {
	if (!pem) return null;
	try {
		return new X509Certificate(pem).raw.toString(url ? 'base64url' : 'base64');
	} catch {
		return null;
	}
}

export const sha256 = (t: string) => createHash('sha256').update(t).digest('hex');

/* Apunta qué raíces dice tener un sensor remoto (el sha256 de su ca-consola.crt), solo si cambió. */
export async function apuntarRaicesSensor(sensor: string, tiene: string | null): Promise<void> {
	if (!tiene || !/^[0-9a-f]{64}$/.test(tiene)) return;
	await db
		.update(s.sensores)
		.set({ caConfiada: tiene })
		.where(
			and(
				eq(s.sensores.id, sensor),
				or(isNull(s.sensores.caConfiada), ne(s.sensores.caConfiada, tiene))
			)
		);
}

/* Los sensores remotos que aún no confían en las raíces de ahora (la nueva incluida). */
export async function sensoresSinRaizNueva(): Promise<
	{ id: string; nombre: string; ultimoLatido: Date | null }[]
> {
	const raices = await raicesParaSensores();
	if (!raices) return [];
	const objetivo = sha256(raices);
	const remotos = await db
		.select({
			id: s.sensores.id,
			nombre: s.sensores.nombre,
			ultimoLatido: s.sensores.ultimoLatido,
			caConfiada: s.sensores.caConfiada
		})
		.from(s.sensores)
		/* Uno retirado no va a recibir la raíz nueva: no tiene que frenar el cambio. */
		.where(and(eq(s.sensores.remoto, true), isNull(s.sensores.retirado)));
	return remotos
		.filter((r) => r.caConfiada !== objetivo)
		.map(({ id, nombre, ultimoLatido }) => ({ id, nombre, ultimoLatido }));
}

export type ResultadoAprobar = { ok: true } | { ok: false; error: string };

/*
 * El administrador confirma que la raíz preparada ya está en los equipos. No
 * se confirma otra que la que se le enseñó (huella), ni con sensores remotos
 * que aún no la tienen, salvo que lo diga (cortarSensores): perderían la consola.
 */
export async function aprobarCambio(
	quien: string,
	huella: string,
	cortarSensores = false
): Promise<ResultadoAprobar> {
	const e = await leerCaNodo();
	if (env.TLS_MODO === 'ficheros' || e?.modo === 'ficheros')
		return { ok: false, error: 'This console uses a certificate from your organization.' };
	if (e?.modo !== 'caddy' || !e.raiz || !e.huella)
		return { ok: false, error: 'There is no new root waiting on this node.' };
	if (e.error) return { ok: false, error: `The node reports a problem with its CA: ${e.error}` };
	if (!mismaHuella(huella, e.huella))
		return {
			ok: false,
			error:
				'The node prepared a different root since you opened this page (for example, the console address changed). Install the one shown now and confirm again.'
		};
	const fuera = await sensoresSinRaizNueva();
	if (fuera.length && !cortarSensores)
		return {
			ok: false,
			error: `These remote sensors do not trust the new root yet and would lose contact with the console: ${fuera
				.map((f) => f.nombre)
				.join(
					', '
				)}. Wait a few minutes for them to pick it up, or confirm that they will need a new install line.`
		};
	const hecho = await cambiar(
		(antes) =>
			antes?.modo === 'caddy' && antes.raiz && !antes.error && mismaHuella(antes.huella, huella)
				? { ...antes, aprobada: { huella: antes.huella!, quien, cuando: new Date().toISOString() } }
				: null,
		[
			{
				quien,
				accion: 'node CA switch confirmed',
				detalle: { huella: e.huella, sensoresCortados: fuera.map((f) => f.id) }
			}
		]
	);
	if (!hecho)
		return {
			ok: false,
			error: 'The node changed its root while you confirmed. Review it and confirm again.'
		};
	return { ok: true };
}

/*
 * Lo que dice el aviso de arriba a quien puede decidirlo: hay una raíz nueva
 * que instalar, el nodo está cambiando o el cambio falló. A los demás, nada.
 */
export async function avisoCa(
	admin: boolean
): Promise<'pendiente' | 'cambiando' | 'fallida' | null> {
	if (!admin || env.TLS_MODO === 'ficheros') return null;
	const e = await leerCaNodo();
	if (e?.modo !== 'caddy' || !e.raiz || e.error) return null;
	if (e.aprobada) return 'cambiando';
	if (e.resultado?.estado === 'fallida' && mismaHuella(e.resultado.huella, e.huella))
		return 'fallida';
	return 'pendiente';
}

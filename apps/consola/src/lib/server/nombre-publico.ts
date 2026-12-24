// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El nombre público del nodo con certificado de confianza (docs/diseno/nombre-publico.md).
 *
 * Al encenderlo en Ajustes → Certificado, la consola pide al panel un nombre propio
 * (`<etiqueta>.nodos.seguridadsi.com`) que apunta a la IP que elige quien lo enciende. El
 * certificado lo pide el actualizador con su clave, que nunca sale de la máquina: la consola
 * solo pasa su CSR al panel, por el canal firmado (nodo gestionado) o con el token del
 * registro (Community registrado), y devuelve tal cual lo que contesta. Todo vive en el
 * ajuste «nombrePublico».
 */
import { isIP } from 'node:net';
import { and, asc, eq, isNull } from 'drizzle-orm';
import { gestionadoPorPanel, llamarAlPanel } from './canal';
import { auditar } from './consultas';
import { db, schema as s } from './db';
import { direccionConsolaDe } from './direccion-consola';
import { env } from '#lib/server/entorno.ts';
import { llamarPorRegistro, puedeRegistrarse, tieneRegistro } from './registro';

export type EstadoNombrePublico =
	/* Hay nombre, pero el actualizador aún no ha pedido el certificado. */
	| 'pendiente'
	| 'emitiendo'
	| 'listo'
	/* El panel dice que no pidió antes el nombre (409). */
	| 'sin-nombre'
	/* El panel no reconoce el registro de Community de este nodo (404 «desconocido»). */
	| 'registro-desconocido'
	/* Cupo de Let's Encrypt o del panel (429): entra más tarde. */
	| 'cupo'
	| 'fallo';

export type NombrePublico = {
	activo: boolean;
	ip: string;
	nombre?: string;
	/* La zona DNS del nombre, como la dice el panel (`nodos.seguridadsi.com`). */
	zona?: string;
	caduca?: string;
	estado: EstadoNombrePublico;
	detalle?: string;
	/* Cuándo cambió por última vez el estado del certificado. */
	actualizado?: string;
	/*
	 * Lo que contó el actualizador con su último CSR: no pudo poner en el nodo el
	 * certificado anterior. Aparte del estado de la emisión, que la respuesta del panel
	 * pisa; se borra con el siguiente CSR que llega sin error.
	 */
	falloNodo?: { detalle: string; cuando: string };
};

/* Por dónde habla este nodo con el panel: el canal firmado o el registro de Community. */
export type Via = 'panel' | 'registro';

const CLAVE = 'nombrePublico';
const MAX_DETALLE = 500;
/* Un CSR PKCS#10 en PEM, P-256 o RSA hasta 4096: muy por debajo de esto. */
export const MAX_CSR = 8 * 1024;

export async function leerNombrePublico(): Promise<NombrePublico | null> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	return (f?.valor as NombrePublico | undefined) ?? null;
}

async function guardar(valor: NombrePublico) {
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

/*
 * El nombre público activo, para aceptar formularios que llegan por él
 * (origen-formularios.ts). Se lee de la base solo cuando el origen no es el de
 * siempre; un fallo de la base cuenta como «no hay».
 */
export async function nombrePublicoActivo(): Promise<string | null> {
	try {
		const n = await leerNombrePublico();
		return n?.activo && n.nombre && nombreValido(n.nombre) ? n.nombre : null;
	} catch {
		return null;
	}
}

export async function viaDelNodo(): Promise<Via | null> {
	if (await gestionadoPorPanel()) return 'panel';
	if ((await puedeRegistrarse()) && (await tieneRegistro())) return 'registro';
	return null;
}

/*
 * IPv4 unicast, como la admite el panel: fuera 0/8, 127/8, 169.254/16, 224/4 (y lo de
 * encima) y 255.255.255.255. Las privadas sí: el nombre suele apuntar a una IP de la red
 * del cliente.
 */
export function ipAdmitida(ip: string): boolean {
	if (isIP(ip) !== 4) return false;
	const [a, b] = ip.split('.').map(Number);
	if (a === 0 || a === 127 || a >= 224) return false;
	return !(a === 169 && b === 254);
}

/* Un nombre DNS en minúsculas, con al menos dos etiquetas: lo único que se guarda y se fía. */
const NOMBRE =
	/^(?=.{4,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
export const nombreValido = (n: unknown): n is string => typeof n === 'string' && NOMBRE.test(n);

/*
 * La IP que se propone al encenderlo: la de la dirección de la consola si es una IP (la
 * que puso el instalador en CONSOLA_DOMINIO, que llega aquí en ORIGIN o CONSOLA_URL); si
 * no, la primera IPv4 de la máquina que cuenta el sensor local.
 */
export function ipSugeridaDe(consola: string | null, ipsSensor: readonly unknown[]): string | null {
	if (consola && ipAdmitida(consola)) return consola;
	for (const ip of ipsSensor) if (typeof ip === 'string' && ipAdmitida(ip)) return ip;
	return null;
}

/* Solo para enseñarla antes de tener nombre: luego manda la del panel (zonaDe). */
export const ZONA_POR_DEFECTO = 'nodos.seguridadsi.com';

/*
 * La zona del nombre: la que dijo el panel, si el nombre cuelga de ella; si no (un panel
 * de antes), todo lo que va tras la primera etiqueta.
 */
export function zonaDe(n: Pick<NombrePublico, 'nombre' | 'zona'>): string | null {
	if (!n.nombre) return null;
	if (nombreValido(n.zona) && n.nombre.endsWith(`.${n.zona}`)) return n.zona;
	const resto = n.nombre.slice(n.nombre.indexOf('.') + 1);
	return nombreValido(resto) ? resto : null;
}

export async function ipSugerida(): Promise<string | null> {
	const d = direccionConsolaDe(env.ORIGIN, env.CONSOLA_URL);
	const consola = d ? new URL(d).hostname : null;
	if (consola && ipAdmitida(consola)) return consola;
	/* El sensor local: el que no es remoto y sigue en servicio, el más antiguo. */
	const [local] = await db
		.select({ capacidades: s.sensores.capacidades })
		.from(s.sensores)
		.where(and(eq(s.sensores.remoto, false), isNull(s.sensores.retirado)))
		.orderBy(asc(s.sensores.creado))
		.limit(1);
	const ips = local?.capacidades?.hechos?.['red.direcciones']?.valor;
	return ipSugeridaDe(consola, Array.isArray(ips) ? ips : []);
}

export type Resultado = { ok: true; nombre: string } | { ok: false; error: string };

const SIN_VIA =
	'This node is not linked to the central panel or registered, so it cannot get a public address.';
const SIN_CONEXION = 'The central panel could not be reached. Try again in a few minutes.';
const REGISTRO_DESCONOCIDO =
	"The central panel does not recognize this node's registration. Register the node again in Settings, then turn the public address on again.";

/* El panel contesta 404 { resultado: 'desconocido' } a un token de registro que ya no conoce. */
const esRegistroDesconocido = (via: Via, status: number, cuerpo: unknown) =>
	via === 'registro' &&
	status === 404 &&
	(cuerpo as { resultado?: unknown } | null)?.resultado === 'desconocido';

type Pedido =
	| { ok: true; nombre: string; zona?: string }
	| { ok: false; error: string; registroDesconocido?: true };

/* Pide al panel el nombre para esa IP (crea la etiqueta o le cambia el A). */
async function pedirNombre(via: Via, ip: string): Promise<Pedido> {
	let r: Response | null;
	try {
		r =
			via === 'panel'
				? await llamarAlPanel('/api/nodo/nombre-publico', JSON.stringify({ ip }))
				: await llamarPorRegistro('/api/registro/nombre-publico', { ip });
	} catch {
		return { ok: false, error: SIN_CONEXION };
	}
	if (!r)
		return {
			ok: false,
			error:
				via === 'panel'
					? 'The link with the central panel is paused. Resume it in Settings → Central first.'
					: SIN_VIA
		};
	const cuerpo = (await r.json().catch(() => null)) as {
		nombre?: unknown;
		zona?: unknown;
		resultado?: unknown;
	} | null;
	if (esRegistroDesconocido(via, r.status, cuerpo))
		return { ok: false, error: REGISTRO_DESCONOCIDO, registroDesconocido: true };
	if (r.status === 503 && cuerpo?.resultado === 'no-disponible')
		return { ok: false, error: 'Public addresses are not available yet. Try again later.' };
	if (r.status === 429)
		return { ok: false, error: 'Too many requests to the central panel. Try again later.' };
	if (!r.ok || !nombreValido(cuerpo?.nombre))
		return { ok: false, error: `The central panel did not assign a name (HTTP ${r.status}).` };
	const nombre = cuerpo.nombre;
	/* La zona solo se fía si el nombre cuelga de ella. */
	const zona =
		nombreValido(cuerpo.zona) && nombre.endsWith(`.${cuerpo.zona}`) ? cuerpo.zona : undefined;
	return { ok: true, nombre, ...(zona ? { zona } : {}) };
}

/* Lo que se guarda con un nombre del panel: con el mismo, se conserva lo del certificado. */
function conNombre(antes: NombrePublico | null, ip: string, p: { nombre: string; zona?: string }) {
	const base: NombrePublico =
		antes?.nombre === p.nombre
			? { ...antes, ip }
			: { activo: true, ip, nombre: p.nombre, estado: 'pendiente' };
	if (p.zona) base.zona = p.zona;
	return base;
}

/* Pide al panel el nombre (o le cambia la IP) y lo enciende. */
export async function activar(ipDada: string, quien: string): Promise<Resultado> {
	const ip = ipDada.trim();
	if (!ipAdmitida(ip))
		return {
			ok: false,
			error:
				'Enter the IPv4 address computers use to reach this console. Loopback, link-local and multicast addresses are not allowed.'
		};
	const via = await viaDelNodo();
	if (!via) return { ok: false, error: SIN_VIA };
	const p = await pedirNombre(via, ip);
	if (!p.ok) {
		if (p.registroDesconocido)
			await apuntar({ estado: 'registro-desconocido', detalle: undefined });
		return { ok: false, error: p.error };
	}
	const antes = await leerNombrePublico();
	const valor = conNombre(antes, ip, p);
	valor.activo = true;
	/* Pedido de nuevo con un registro que ahora sí vale: el estado de antes ya no aplica. */
	if (valor.estado === 'registro-desconocido') valor.estado = 'pendiente';
	await guardar(valor);
	await auditar(quien, 'public address turned on', { nombre: p.nombre, ip });
	return { ok: true, nombre: p.nombre };
}

/* Lo apaga: el actualizador quita el sitio. El nombre se queda reservado en el panel. */
export async function desactivar(quien: string): Promise<void> {
	const antes = await leerNombrePublico();
	if (!antes?.activo) return;
	await guardar({ ...antes, activo: false });
	await auditar(quien, 'public address turned off', { nombre: antes.nombre ?? null });
}

/* GET /api/actualizador/nombre-publico. */
export async function paraElActualizador(): Promise<
	{ activo: false } | { activo: true; nombre: string }
> {
	const n = await leerNombrePublico();
	return n?.activo && nombreValido(n.nombre)
		? { activo: true, nombre: n.nombre }
		: { activo: false };
}

const texto = (v: unknown) => (typeof v === 'string' ? v.slice(0, MAX_DETALLE) : undefined);

/*
 * POST /api/actualizador/nombre-publico: el CSR del actualizador al panel, y su respuesta
 * tal cual (200, 202, 409, 429, 502…). Lo que dice se apunta en el ajuste para la pantalla.
 * Dos excepciones:
 * - El panel ya no tiene ese nombre para este nodo (409 «sin-nombre», o 400 «csr-invalido»
 *   porque el CSR lleva un nombre que ya no es el suyo: registros fusionados, un nombre
 *   perdido). Se le vuelve a pedir el nombre con la IP guardada, una vez, y se guarda el
 *   que dé; la respuesta sigue siendo la del panel y el actualizador repite con el nombre
 *   nuevo en su siguiente vuelta.
 * - El panel no reconoce el registro de Community (404 «desconocido»): 409
 *   «registro-desconocido», que no es el 404 de «consola demasiado vieja» que entiende el
 *   actualizador, y la pantalla pide registrarlo de nuevo.
 */
export async function pasarCsr(
	csr: string,
	errorNodo?: string
): Promise<{ status: number; body: unknown }> {
	const n = await leerNombrePublico();
	if (!n?.activo || !nombreValido(n.nombre))
		return { status: 409, body: { resultado: 'no-activo' } };
	/* El error del nodo se queda aquí: al panel solo va el CSR. */
	const detalleNodo = texto(errorNodo)?.trim();
	if (detalleNodo)
		await apuntar({ falloNodo: { detalle: detalleNodo, cuando: new Date().toISOString() } });
	else if (n.falloNodo) await apuntar({ falloNodo: undefined });
	const via = await viaDelNodo();
	if (!via) return { status: 503, body: { resultado: 'no-disponible' } };
	let r: Response | null;
	try {
		r =
			via === 'panel'
				? await llamarAlPanel('/api/nodo/certificado-publico', JSON.stringify({ csr }), 30_000)
				: await llamarPorRegistro('/api/registro/certificado-publico', { csr }, 30_000);
	} catch {
		await apuntar({ estado: 'fallo', detalle: SIN_CONEXION });
		return { status: 502, body: { resultado: 'sin-conexion', detalle: SIN_CONEXION } };
	}
	if (!r) return { status: 503, body: { resultado: 'no-disponible' } };
	const body = (await r.json().catch(() => null)) as Record<string, unknown> | null;
	if (esRegistroDesconocido(via, r.status, body)) {
		await apuntar({ estado: 'registro-desconocido', detalle: undefined });
		return { status: 409, body: { resultado: 'registro-desconocido' } };
	}
	if (
		(r.status === 409 && body?.resultado === 'sin-nombre') ||
		(r.status === 400 && body?.resultado === 'csr-invalido')
	)
		return pedirOtraVez(via, n, { status: r.status, body });
	/* El nombre no cambia por lo que diga esta respuesta: es el que se pidió al encenderlo. */
	if (r.status === 200 && body?.nombre === n.nombre && typeof body.caduca === 'string')
		await apuntar({ estado: 'listo', caduca: texto(body.caduca), detalle: undefined });
	else if (r.status === 202) await apuntar({ estado: 'emitiendo', detalle: undefined });
	else if (r.status === 409)
		await apuntar({ estado: 'sin-nombre', detalle: texto(body?.resultado) });
	else if (r.status === 429) await apuntar({ estado: 'cupo', detalle: undefined });
	else
		await apuntar({
			estado: 'fallo',
			detalle: texto(body?.detalle) ?? `The central panel responded HTTP ${r.status}.`
		});
	return { status: r.status, body };
}

/* El panel no tiene el nombre de este nodo: se le pide otra vez con la IP guardada. */
async function pedirOtraVez(
	via: Via,
	n: NombrePublico,
	respuesta: { status: number; body: Record<string, unknown> | null }
): Promise<{ status: number; body: unknown }> {
	const p = await pedirNombre(via, n.ip);
	if (!p.ok) {
		if (p.registroDesconocido) {
			await apuntar({ estado: 'registro-desconocido', detalle: undefined });
			return { status: 409, body: { resultado: 'registro-desconocido' } };
		}
		await apuntar({ estado: 'sin-nombre', detalle: p.error });
		return respuesta;
	}
	/* Sigue encendido con lo que haya cambiado entretanto (apagarlo a la vez, p. ej.). */
	const ahora = (await leerNombrePublico()) ?? n;
	const valor = conNombre(ahora, ahora.ip, p);
	valor.activo = ahora.activo;
	valor.estado = 'pendiente';
	if (p.nombre !== n.nombre) {
		valor.detalle = `The central panel no longer had ${n.nombre} for this node and assigned ${p.nombre}.`;
		delete valor.caduca;
	} else delete valor.detalle;
	valor.actualizado = new Date().toISOString();
	await guardar(valor);
	if (p.nombre !== n.nombre)
		await auditar('updater', 'public address name reassigned', {
			antes: n.nombre ?? null,
			nombre: p.nombre
		});
	return respuesta;
}

async function apuntar(cambio: Partial<NombrePublico>) {
	const antes = await leerNombrePublico();
	if (!antes) return;
	const valor: NombrePublico = { ...antes, ...cambio, actualizado: new Date().toISOString() };
	if (valor.detalle === undefined) delete valor.detalle;
	if (valor.falloNodo === undefined) delete valor.falloNodo;
	await guardar(valor);
}

/* El cuerpo del actualizador, leído a trozos y cortado al pasar del tope. null si no cabe. */
export async function leerConTope(request: Request, tope: number): Promise<string | null> {
	if (Number(request.headers.get('content-length') ?? 0) > tope) return null;
	if (!request.body) return '';
	const lector = request.body.getReader();
	const trozos: Uint8Array[] = [];
	let n = 0;
	for (;;) {
		const { done, value } = await lector.read();
		if (done) break;
		n += value.byteLength;
		if (n > tope) {
			await lector.cancel().catch(() => {});
			return null;
		}
		trozos.push(value);
	}
	return Buffer.concat(trozos).toString('utf8');
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Renovar entre versiones las listas de ThreatDefence (listas.ts). Ver
 * docs/diseno/agentes-ataque-threatdefence.md, punto 6, «Estado».
 *
 * - Con panel: el estado firmado trae la huella y la fecha de las que reparte (`listasAgentes`).
 *   Si la huella es otra, el nodo las pide por el canal (/api/nodo/listas-agentes), pero no
 *   antes de `emitida` más un retardo que sale de su id (hasta 2 h): miles de nodos no bajan
 *   300 KB a la vez cuando el técnico cambia el commit.
 * - Community registrado: cada 6 horas pregunta con su token y la huella de lo último que vio
 *   (If-None-Match). Sin cambios, el panel contesta 304 sin cuerpo.
 * - Community sin registro: se queda con la de la imagen, que se renueva con cada versión.
 *
 * Lo que llega se comprueba entero antes de tocar nada: tamaño (al leer, no después), huella,
 * firma (la del panel; o el certificado del registro con las claves de publicación y la firma
 * de su clave), forma, filas de cebo fuera, y que sea de un commit posterior al de las que hay
 * (incluida la de la imagen). Lo que no vale no sustituye a nada: el nodo sigue con la suya, lo
 * apunta en la auditoría una vez y no lo vuelve a pedir en una hora.
 */
import { createHash } from 'node:crypto';
import {
	huellaListasAgentes,
	MAX_BYTES_LISTAS_AGENTES,
	validarListasAgentes,
	verificarListasAgentes,
	type Confianza,
	type ListasAgentes
} from '@sugardaddy/canal';
import { adoptarListas, fuenteListas } from './listas';

/* Lo firmado más el sobre (firmas y certificado): un poco más que la lista. */
export const MAX_RESPUESTA = MAX_BYTES_LISTAS_AGENTES + 64 * 1024;
/* El retardo de cada nodo tras un cambio, para repartir las descargas. */
export const ESCALON_MS = 2 * 3600_000;
/* Tras un fallo con una huella, no se vuelve a pedir esa misma en una hora. */
export const PAUSA_FALLO_MS = 3600_000;

type Via = 'canal' | 'registro';
type Guardada = { huella: string; origen: Via; recibida: string; listas: ListasAgentes };
type Intento = { huella: string; resultado: Resultado; motivo?: string; cuando: string };

export type Resultado =
	'adoptada' | 'vieja' | 'rechazada' | 'sin-conexion' | 'esperando' | 'sin-cambios' | 'no-toca';

/* Dónde se guarda: en los ajustes de la base. Se cambia en las pruebas. */
export type Almacen = {
	leer<T>(clave: string): Promise<T | null>;
	poner(clave: string, valor: unknown): Promise<void>;
	auditar(quien: string, accion: string, detalle: Record<string, unknown>): Promise<void>;
};

const enBase: Almacen = {
	async leer<T>(clave: string) {
		const [{ db, schema: s }, { eq }] = await Promise.all([import('../db'), import('drizzle-orm')]);
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, clave));
		return (f?.valor as T | undefined) ?? null;
	},
	async poner(clave, valor) {
		const { db, schema: s } = await import('../db');
		await db
			.insert(s.ajustes)
			.values({ clave, valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	},
	async auditar(quien, accion, detalle) {
		const { auditar } = await import('../consultas');
		await auditar(quien, accion, detalle);
	}
};
let almacen = enBase;

export function _probar(a: Almacen | null) {
	almacen = a ?? enBase;
}

const GUARDADA = 'listas-agentes';
const INTENTO = 'listas-agentes-intento';

/* Al arrancar: la que se bajó en otra vida del proceso, si es más nueva que la de la imagen. */
export async function cargarGuardadas() {
	const g = await almacen.leer<Guardada>(GUARDADA);
	if (!g) return;
	/* Se vuelve a mirar la forma: un ajuste a mano o de una versión anterior no entra a ciegas. */
	const v = validarListasAgentes(g.listas);
	if (v.ok) adoptarListas(v.listas, g.origen);
}

/* El cuerpo de una respuesta, cortado al pasar del tope (Content-Length y al leer). */
export async function textoAcotado(r: Response, max = MAX_RESPUESTA): Promise<string | null> {
	const largo = Number(r.headers.get('content-length'));
	if (Number.isFinite(largo) && largo > max) {
		await r.body?.cancel().catch(() => {});
		return null;
	}
	if (!r.body) return '';
	const lector = r.body.getReader();
	const trozos: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await lector.read();
		if (done) break;
		total += value.byteLength;
		if (total > max) {
			await lector.cancel().catch(() => {});
			return null;
		}
		trozos.push(value);
	}
	return Buffer.concat(trozos).toString('utf8');
}

/* De 0 a ESCALON_MS, siempre el mismo para el mismo nodo. */
export const retardoDe = (nodo: string) =>
	parseInt(createHash('sha256').update(nodo).digest('hex').slice(0, 8), 16) % ESCALON_MS;

/* ¿Hay que (volver a) pedir esta huella? Lo que se resolvió no; lo que falló, pasada la pausa. */
async function tocaPedir(huella: string, ahora: number) {
	const i = await almacen.leer<Intento>(INTENTO);
	if (!i || i.huella !== huella) return true;
	if (i.resultado === 'adoptada' || i.resultado === 'vieja') return false;
	return ahora - Date.parse(i.cuando) >= PAUSA_FALLO_MS;
}

async function apuntar(quien: string, huella: string, resultado: Resultado, motivo?: string) {
	const previo = await almacen.leer<Intento>(INTENTO);
	await almacen.poner(INTENTO, {
		huella,
		resultado,
		...(motivo ? { motivo } : {}),
		cuando: new Date().toISOString()
	});
	/* A la auditoría, una vez por huella y resultado: no un apunte por latido. */
	if (resultado === 'rechazada' && (previo?.huella !== huella || previo.resultado !== resultado))
		await almacen.auditar(quien, 'ThreatDefence lists rejected', { motivo });
}

/*
 * Comprueba lo que ha llegado y, si vale y es más nuevo, lo usa y lo guarda. `huella`: la que
 * anunciaba el estado firmado (canal); lo que llega tiene que ser eso y no otra cosa.
 */
export async function recibir(
	cuerpo: string,
	via: Via,
	claves: { panel: readonly string[] } | { publicacion: Confianza },
	quien: string,
	huella?: string
): Promise<{ resultado: Resultado; motivo?: string }> {
	let f: { lista?: unknown };
	try {
		f = JSON.parse(cuerpo);
	} catch {
		f = {};
	}
	const texto = typeof f?.lista === 'string' ? f.lista : '';
	const h = huellaListasAgentes(texto);
	if (huella && h !== huella) {
		await apuntar(quien, huella, 'rechazada', 'not the list the signed state announced');
		return { resultado: 'rechazada', motivo: 'not the list the signed state announced' };
	}
	const v = verificarListasAgentes(f, claves);
	if (!v.ok) {
		await apuntar(quien, h, 'rechazada', v.motivo);
		return { resultado: 'rechazada', motivo: v.motivo };
	}
	const r = adoptarListas(v.listas, via);
	if (r === 'adoptada') {
		await almacen.poner(GUARDADA, {
			huella: h,
			origen: via,
			recibida: new Date().toISOString(),
			listas: v.listas
		} satisfies Guardada);
		await almacen.auditar(quien, 'ThreatDefence lists updated', {
			commit: v.listas.fuente.commit,
			consolas: Object.keys(v.listas.consolas).length,
			informes: Object.keys(v.listas.informes).length,
			redes: Object.keys(v.listas.redes).length,
			...(v.descartadas ? { descartadas: v.descartadas } : {})
		});
	}
	await apuntar(quien, h, r);
	return { resultado: r };
}

/*
 * Por el canal: `info` es lo que dice el estado firmado. `pedir` hace la petición firmada al
 * panel. Nunca lanza: lo peor es quedarse con la que hay.
 */
export async function porCanal(o: {
	nodo: string;
	info: { huella: string; emitida: string } | null;
	claves: readonly string[];
	pedir: () => Promise<Response>;
	ahora?: number;
}): Promise<{ resultado: Resultado; motivo?: string }> {
	const ahora = o.ahora ?? Date.now();
	const quien = `node ${o.nodo}`;
	/* Nulo: este panel no reparte listas. Se queda la que hay, no se borra. */
	if (!o.info || typeof o.info.huella !== 'string' || !/^[0-9a-f]{64}$/.test(o.info.huella))
		return { resultado: 'no-toca' };
	try {
		if (!(await tocaPedir(o.info.huella, ahora))) return { resultado: 'sin-cambios' };
		const desde = Date.parse(o.info.emitida);
		if (Number.isFinite(desde) && ahora < desde + retardoDe(o.nodo))
			return { resultado: 'esperando' };
		let r: Response;
		try {
			r = await o.pedir();
		} catch {
			return { resultado: 'sin-conexion' };
		}
		if (!r.ok) {
			await r.body?.cancel().catch(() => {});
			return { resultado: 'sin-conexion' };
		}
		const cuerpo = await textoAcotado(r).catch(() => undefined);
		if (cuerpo === undefined) return { resultado: 'sin-conexion' };
		if (cuerpo === null) {
			await apuntar(quien, o.info.huella, 'rechazada', 'the list is too large');
			return { resultado: 'rechazada', motivo: 'the list is too large' };
		}
		return await recibir(cuerpo, 'canal', { panel: o.claves }, quien, o.info.huella);
	} catch (e) {
		console.error('[agentes-ataque] canal', e);
		return { resultado: 'sin-conexion' };
	}
}

/*
 * Community registrado. `pedir(huella)` manda el token y la huella de lo último visto, y
 * devuelve la respuesta (null si no está registrado). Nunca lanza.
 */
export async function porRegistro(o: {
	publicacion: Confianza | null;
	pedir: (huella: string | null) => Promise<Response | null>;
}): Promise<{ resultado: Resultado; motivo?: string }> {
	if (!o.publicacion) return { resultado: 'no-toca' };
	try {
		/* La huella de lo último visto; la de un fallo, solo durante la pausa (luego se reintenta). */
		const i = await almacen.leer<Intento>(INTENTO);
		const visto = i && !(await tocaPedir(i.huella, Date.now())) ? i.huella : null;
		let r: Response | null;
		try {
			r = await o.pedir(visto);
		} catch {
			return { resultado: 'sin-conexion' };
		}
		if (!r) return { resultado: 'no-toca' };
		if (r.status === 304) return { resultado: 'sin-cambios' };
		if (!r.ok) {
			await r.body?.cancel().catch(() => {});
			return { resultado: 'sin-conexion' };
		}
		const cuerpo = await textoAcotado(r).catch(() => undefined);
		if (cuerpo === undefined) return { resultado: 'sin-conexion' };
		if (cuerpo === null) return { resultado: 'rechazada', motivo: 'the list is too large' };
		return await recibir(cuerpo, 'registro', { publicacion: o.publicacion }, 'registration');
	} catch (e) {
		console.error('[agentes-ataque] registro', e);
		return { resultado: 'sin-conexion' };
	}
}

/* Para la consola y las pruebas: de qué commit son las que se usan y de dónde salen. */
export { fuenteListas };

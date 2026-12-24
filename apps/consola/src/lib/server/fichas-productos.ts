// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las fichas de producto que emula el panel (docs/diseno/imitar-producto.md), para la trampa
 * servicio-a-medida. El estado firmado de cada latido trae, por producto emulado, la huella de
 * su ficha firmada. Si cambia, el nodo la pide por el canal (/api/nodo/fichas-productos), la
 * comprueba (firma del panel, tipo, producto y huella anunciada) y la guarda. Lo que no vale no
 * sustituye a nada: se queda la que había y no se vuelve a pedir esa huella en una hora.
 *
 * Una ficha nunca se borra: un producto que deja de anunciarse (otro panel, un fallo) sigue
 * sirviendo a las trampas que lo imitan. Un nodo sin panel (Community) no tiene ninguna.
 */
import {
	formaDeRuta,
	huellaFichaProducto,
	MAX_BYTES_FICHA_PRODUCTO,
	MAX_SONDEOS_SUBIDA,
	PRODUCTO_RE,
	type SondeoProducto,
	verificarFichaProducto
} from '@sugardaddy/canal';
import { textoAcotado } from './agentes-ataque/sincronizar';

const CLAVE = 'fichas-productos';
const PAUSA_FALLO_MS = 3600_000;
const MAX_RESPUESTA = MAX_BYTES_FICHA_PRODUCTO + 64 * 1024;

export type Guardada = { huella: string; nombre: string; cves: number; ficha: string };
type Anuncio = Record<string, { huella: string; nombre: string; cves: number }>;

export type Almacen = {
	leer(): Promise<Record<string, Guardada>>;
	poner(v: Record<string, Guardada>): Promise<void>;
	auditar(quien: string, accion: string, detalle: Record<string, unknown>): Promise<void>;
};

const enBase: Almacen = {
	async leer() {
		const [{ db, schema: s }, { eq }] = await Promise.all([import('./db'), import('drizzle-orm')]);
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
		return (f?.valor as Record<string, Guardada> | undefined) ?? {};
	},
	async poner(valor) {
		const { db, schema: s } = await import('./db');
		await db
			.insert(s.ajustes)
			.values({ clave: CLAVE, valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	},
	async auditar(quien, accion, detalle) {
		const { auditar } = await import('./consultas');
		await auditar(quien, accion, detalle);
	}
};
let almacen = enBase;
/* Las huellas que fallaron, y cuándo: no se piden otra vez hasta pasada la pausa. */
const fallos = new Map<string, { huella: string; cuando: number }>();

export function _probar(a: Almacen | null) {
	almacen = a ?? enBase;
	fallos.clear();
}

/*
 * Por el canal: `anuncio` es lo del estado firmado; `pedir(producto)` hace la petición firmada.
 * Devuelve los productos que se pusieron al día. Nunca lanza.
 */
export async function porCanal(o: {
	nodo: string;
	anuncio: Anuncio | null | undefined;
	claves: readonly string[];
	pedir: (producto: string) => Promise<Response>;
	ahora?: number;
}): Promise<string[]> {
	if (!o.anuncio || typeof o.anuncio !== 'object') return [];
	const ahora = o.ahora ?? Date.now();
	const quien = `node ${o.nodo}`;
	const hechos: string[] = [];
	try {
		const guardadas = await almacen.leer();
		for (const [producto, a] of Object.entries(o.anuncio)) {
			if (!PRODUCTO_RE.test(producto) || !/^[0-9a-f]{64}$/.test(a?.huella ?? '')) continue;
			if (guardadas[producto]?.huella === a.huella) continue;
			const f = fallos.get(producto);
			if (f?.huella === a.huella && ahora - f.cuando < PAUSA_FALLO_MS) continue;
			const fallar = async (motivo: string) => {
				fallos.set(producto, { huella: a.huella, cuando: ahora });
				await almacen.auditar(quien, 'Product sheet rejected', { producto, motivo });
			};
			let r: Response;
			try {
				r = await o.pedir(producto);
			} catch {
				continue;
			}
			if (!r.ok) {
				await r.body?.cancel().catch(() => {});
				continue;
			}
			const cuerpo = await textoAcotado(r, MAX_RESPUESTA).catch(() => undefined);
			if (cuerpo === undefined) continue;
			if (cuerpo === null) {
				await fallar('the sheet is too large');
				continue;
			}
			let x: { lista?: unknown };
			try {
				x = JSON.parse(cuerpo);
			} catch {
				x = {};
			}
			if (typeof x?.lista !== 'string' || huellaFichaProducto(x.lista) !== a.huella) {
				await fallar('not the sheet the signed state announced');
				continue;
			}
			const v = verificarFichaProducto(x, o.claves, producto);
			if (!v.ok) {
				await fallar(v.motivo);
				continue;
			}
			guardadas[producto] = {
				huella: a.huella,
				nombre: String(a.nombre ?? producto).slice(0, 200),
				cves: Number(a.cves) || 0,
				ficha: v.ficha
			};
			await almacen.poner(guardadas);
			await almacen.auditar(quien, 'Product sheet updated', { producto, cves: a.cves });
			hechos.push(producto);
		}
	} catch (e) {
		console.error('[fichas-productos]', e);
	}
	return hechos;
}

/* Los productos que se pueden imitar en este nodo, para el desplegable de la consola. */
export async function productosDisponibles() {
	return Object.entries(await almacen.leer())
		.map(([producto, g]) => ({ producto, nombre: g.nombre, cves: g.cves }))
		.sort((a, b) => a.producto.localeCompare(b.producto));
}

/*
 * El desplegable de cada parámetro x-producto, con la forma de las opciones de x-trampa
 * (pasos.ts, opcionesDeObjetivo): los productos cuya ficha tiene este nodo.
 */
export async function opcionesDeProducto(h: {
	parametros: { properties: Record<string, unknown> };
}) {
	const claves = Object.entries(h.parametros.properties)
		.filter(([, d]) => (d as { 'x-producto'?: unknown } | undefined)?.['x-producto'])
		.map(([k]) => k);
	if (!claves.length) return {};
	const opciones = (await productosDisponibles()).map((p) => ({
		id: p.producto,
		nombre: `${p.producto} (${p.cves} CVE${p.cves === 1 ? '' : 's'})`,
		destino: '',
		motivo: null,
		externa: false
	}));
	return Object.fromEntries(claves.map((k) => [k, opciones]));
}

/*
 * Los parámetros x-ficha los rellena la consola, nunca quien despliega: la ficha guardada (y
 * verificada) del producto que dice su x-ficha, o '' (la web de siempre). Lo que llegue en
 * ellos se pisa.
 */
export async function conFichas<T extends Record<string, unknown>>(
	properties: Record<string, unknown>,
	valores: T
): Promise<T> {
	let out = valores;
	for (const [nombre, def] of Object.entries(properties)) {
		const origen = (def as { 'x-ficha'?: unknown } | undefined)?.['x-ficha'];
		if (typeof origen === 'string') out = { ...out, [nombre]: await fichaDe(valores[origen]) };
	}
	return out;
}

/* La ficha (JSON, como la lee la trampa) de un producto, o '' si no hay: la web de siempre. */
export async function fichaDe(producto: unknown): Promise<string> {
	if (typeof producto !== 'string' || !producto) return '';
	return (await almacen.leer())[producto]?.ficha ?? '';
}

/*
 * Lo que recibieron las trampas que imitan un producto y su ficha no conocía (sondeos y
 * datos a rutas que el producto no tiene), desde la última subida y agrupado por producto,
 * método y forma de la ruta: el panel lo junta entre clientes como «posible exploit nuevo».
 * Sin IPs ni lo que mandaron (formaDeRuta). Lo mismo que los indicadores: sin pruebas ni lo
 * apartado de la inteligencia. `hasta` es lo mirado, se suba o no.
 */
const MARCA_SONDEOS = 'sondeos-producto-marca';
const MAX_EVENTOS_SONDEOS = 50_000;
const MARGEN_SONDEOS_MS = 5 * 60_000;

export async function sondeosPendientes(): Promise<{ sondeos: SondeoProducto[]; hasta: string }> {
	const [
		{ db, schema: s },
		{ and, eq, inArray, sql },
		{ noApartadoDeInteligencia },
		{ lineaJson }
	] = await Promise.all([
		import('./db'),
		import('drizzle-orm'),
		import('./inteligencia'),
		import('./linea-json')
	]);
	const [m] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, MARCA_SONDEOS));
	const desde = (m?.valor as { hasta?: string } | undefined)?.hasta ?? new Date(0).toISOString();
	/*
	 * Se mira hasta hace unos minutos, no hasta ahora: lo que aún se esté guardando entra la
	 * próxima vez, y la marca puede avanzar aunque no salga nada. Antes, sin ningún sondeo, la
	 * marca se quedaba en 1970 y cada latido recorría todos los eventos abriendo el JSON de
	 * cada línea: en un nodo con 4,7 millones, la base a tope de disco y la consola a 10 s
	 * por pantalla (0.33.27).
	 */
	const corte = new Date(Date.now() - MARGEN_SONDEOS_MS);
	const marca = corte > new Date(desde) ? corte.toISOString() : desde;
	/* Solo las trampas que imitan un producto, por su índice; si no hay ninguna, nada que leer. */
	const imitan = (
		await db
			.select({ id: s.trampas.id })
			.from(s.trampas)
			.where(
				and(
					eq(s.trampas.modulo, 'servicio-a-medida'),
					sql`coalesce(${s.trampas.parametros} ->> 'producto', '') <> ''`
				)
			)
	).map((t) => t.id);
	if (!imitan.length) return { sondeos: [], hasta: marca };
	const detalle = (k: string) => sql<string>`${lineaJson(s.eventos.linea)} -> 'detalle' ->> ${k}`;
	const filas = await db
		.select({
			producto: sql<string>`${s.trampas.parametros} ->> 'producto'`,
			metodo: detalle('metodo'),
			ruta: detalle('ruta'),
			ip: s.eventos.ip,
			recibido: sql<string>`to_char(${s.eventos.recibido} at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`
		})
		.from(s.eventos)
		.innerJoin(s.trampas, eq(s.trampas.id, s.eventos.trampa))
		.where(
			and(
				inArray(s.eventos.trampa, imitan),
				sql`${s.eventos.recibido} > ${desde}::timestamptz`,
				sql`${s.eventos.recibido} <= ${marca}::timestamptz`,
				eq(s.eventos.modulo, 'servicio-a-medida'),
				eq(s.eventos.prueba, false),
				sql`coalesce(${s.trampas.parametros} ->> 'producto', '') <> ''`,
				sql`${detalle('eventid')} in ('medida.sondeo', 'medida.datos')`,
				noApartadoDeInteligencia()
			)
		)
		.orderBy(s.eventos.recibido)
		.limit(MAX_EVENTOS_SONDEOS);
	const grupos = new Map<string, SondeoProducto & { conIps: Set<string> }>();
	for (const f of filas) {
		if (!PRODUCTO_RE.test(f.producto ?? '') || !/^[A-Z]{1,16}$/.test(f.metodo ?? '')) continue;
		if (!f.ruta?.startsWith('/')) continue;
		const ruta = formaDeRuta(f.ruta);
		const k = `${f.producto} ${f.metodo} ${ruta}`;
		const g = grupos.get(k) ?? {
			producto: f.producto,
			metodo: f.metodo,
			ruta,
			ips: 0,
			veces: 0,
			conIps: new Set()
		};
		g.veces++;
		if (f.ip) g.conIps.add(f.ip);
		grupos.set(k, g);
	}
	const sondeos = [...grupos.values()]
		.map(({ conIps, ...g }) => ({ ...g, ips: Math.max(1, conIps.size) }))
		.sort((a, b) => b.ips - a.ips || b.veces - a.veces)
		.slice(0, MAX_SONDEOS_SUBIDA);
	/* Con el tope de filas, lo mirado llega hasta la última leída: lo demás, la próxima vez. */
	return {
		sondeos,
		hasta: filas.length === MAX_EVENTOS_SONDEOS ? filas.at(-1)!.recibido : marca
	};
}

export async function marcarSondeos(hasta: string) {
	const { db, schema: s } = await import('./db');
	const valor = { hasta };
	await db
		.insert(s.ajustes)
		.values({ clave: MARCA_SONDEOS, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

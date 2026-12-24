// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Fichas de producto (docs/diseno/imitar-producto.md): lo que el panel firma para que la
 * trampa servicio-a-medida imite un producto con CVE. El texto firmado lleva su `tipo`, para
 * que una firma de ficha no valga por otra cosa firmada con la misma clave. Solo es dato:
 * rutas, cabeceras y cuerpos fijos; la trampa no ejecuta nada de lo que trae.
 */
import { createHash } from 'node:crypto';
import { motivoFirmas, type Firma } from './confianza.ts';
import { firmadoPorPanel } from './panel.ts';

/* Lo que acepta la trampa (ficha.go, maxFicha). */
export const MAX_BYTES_FICHA_PRODUCTO = 4 << 20;
/* El id de un producto: «vendor-product» en minúsculas. */
export const PRODUCTO_RE = /^[a-z0-9][a-z0-9-]{0,127}$/;

export type FichaProductoFirmada = { lista: string; firma: string; firmas?: Firma[] };
export type FichaProductoLeida = { ok: true; producto: string; ficha: string; emitida: string };

export const huellaFichaProducto = (texto: string) =>
	createHash('sha256').update(texto).digest('hex');

const esObjeto = (x: unknown): x is Record<string, unknown> =>
	typeof x === 'object' && x !== null && !Array.isArray(x);

/*
 * Comprueba una ficha firmada por el panel: firma, tipo, y que sea del producto pedido.
 * Devuelve la ficha como texto JSON, tal cual la lee la trampa.
 */
export function verificarFichaProducto(
	f: unknown,
	panel: string | readonly string[],
	producto: string
): FichaProductoLeida | { ok: false; motivo: string } {
	const x = f as FichaProductoFirmada & { delegacion?: unknown };
	if (!esObjeto(x) || typeof x.lista !== 'string' || typeof x.firma !== 'string')
		return { ok: false, motivo: 'does not have the form of a signed sheet' };
	if (Buffer.byteLength(x.lista) > MAX_BYTES_FICHA_PRODUCTO)
		return { ok: false, motivo: 'the sheet is too large' };
	if (x.delegacion !== undefined)
		return { ok: false, motivo: 'a sheet from Central carries no certificate' };
	if (motivoFirmas(x.firmas) || !firmadoPorPanel(panel, x.lista, x.firma, x.firmas))
		return { ok: false, motivo: 'sheet not signed by Central' };
	let o: unknown;
	try {
		o = JSON.parse(x.lista);
	} catch {
		return { ok: false, motivo: 'the signed content is not JSON' };
	}
	if (!esObjeto(o) || o.version !== 1 || o.tipo !== 'ficha-producto')
		return { ok: false, motivo: 'not a product sheet' };
	const fi = o.ficha;
	if (
		!esObjeto(fi) ||
		fi.formato !== 1 ||
		fi.id !== producto ||
		!PRODUCTO_RE.test(producto) ||
		!Array.isArray(fi.respuestas) ||
		typeof o.emitida !== 'string'
	)
		return { ok: false, motivo: 'not the sheet of that product' };
	return { ok: true, producto, ficha: JSON.stringify(fi), emitida: o.emitida };
}

/*
 * Lo que la trampa que imita un producto recibió y ninguna respuesta de su ficha conocía
 * (sondeos y datos enviados a rutas que el producto no tiene): el nodo lo sube agrupado y
 * el panel lo junta entre clientes como «posible exploit nuevo». Sin IPs ni valores: el
 * producto, el método y la ruta con solo los nombres de sus parámetros.
 */
export type SondeoProducto = {
	producto: string;
	metodo: string;
	ruta: string;
	ips: number;
	veces: number;
};
export const MAX_SONDEOS_SUBIDA = 500;
export const MAX_RUTA_SONDEO = 300;

/* «/a/b?x=1&cmd=id&x=2» → «/a/b?cmd&x»: la forma de la petición, sin lo que mandó. */
export function formaDeRuta(ruta: string): string {
	const [camino, consulta = ''] = ruta.split('?', 2);
	const nombres = [
		...new Set(
			consulta
				.split('&')
				.map((p) => p.split('=')[0])
				.filter(Boolean)
		)
	].sort();
	const r = camino + (nombres.length ? `?${nombres.join('&')}` : '');
	return r.slice(0, MAX_RUTA_SONDEO);
}

export function sondeoValido(x: unknown): x is SondeoProducto {
	const s = x as SondeoProducto;
	return (
		!!s &&
		typeof s === 'object' &&
		typeof s.producto === 'string' &&
		PRODUCTO_RE.test(s.producto) &&
		typeof s.metodo === 'string' &&
		/^[A-Z]{1,16}$/.test(s.metodo) &&
		typeof s.ruta === 'string' &&
		s.ruta.startsWith('/') &&
		s.ruta.length <= MAX_RUTA_SONDEO &&
		Number.isInteger(s.ips) &&
		s.ips >= 1 &&
		s.ips <= 1_000_000 &&
		Number.isInteger(s.veces) &&
		s.veces >= s.ips &&
		s.veces <= 10_000_000
	);
}

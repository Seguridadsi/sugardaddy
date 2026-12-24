// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que sirven las listas dinámicas externas (routes/api/edl/*): un tope de líneas y una
 * caché de unos segundos. Antes cada petición generaba la lista entera desde la base y la
 * mandaba sin límite: con la lista común de decenas de miles de entradas y varios cortafuegos
 * (o alguien con la credencial) preguntando a la vez, eran lecturas enteras de la tabla sin fin.
 *
 *  - Caché por lista, MS_CACHE_EDL: peticiones simultáneas comparten UNA generación (se guarda la
 *    promesa) y un fallo no se recuerda. Un cambio en las listas llega a los firewalls en esos
 *    segundos, lejos de lo que ellos tardan en releer (minutos).
 *  - Tope duro, MAX_LINEAS_EDL: los cortafuegos tienen el suyo (FortiGate, 100.000 por feed) y
 *    uno que lo supera rechaza la lista ENTERA, que es peor que servir las primeras. Si se pasa,
 *    se corta, se dice en la cabecera `x-edl-truncated` y queda en el registro (una vez por
 *    ventana de caché).
 */
export const MAX_LINEAS_EDL = 100_000;
export const MS_CACHE_EDL = 10_000;

export type RespuestaEdl = { lineas: string[]; cortadas: number };
type Entrada = { hasta: number; lineas: Promise<RespuestaEdl> };
const cache = new Map<string, Entrada>();

export function _vaciarCacheEdl() {
	cache.clear();
}

export async function lineasEdl(
	clave: string,
	generar: () => Promise<string[]>,
	ahora = Date.now()
): Promise<RespuestaEdl> {
	const hay = cache.get(clave);
	if (hay && hay.hasta > ahora) return hay.lineas;
	const lineas = generar().then((todas) => {
		if (todas.length <= MAX_LINEAS_EDL) return { lineas: todas, cortadas: 0 };
		console.warn(
			`[edl] ${clave}: ${todas.length} entries, cut to ${MAX_LINEAS_EDL} (firewalls reject longer feeds)`
		);
		return { lineas: todas.slice(0, MAX_LINEAS_EDL), cortadas: todas.length - MAX_LINEAS_EDL };
	});
	cache.set(clave, { hasta: ahora + MS_CACHE_EDL, lineas });
	/* Lo que falla no se recuerda: la siguiente petición lo vuelve a intentar. */
	lineas.catch(() => {
		if (cache.get(clave)?.lineas === lineas) cache.delete(clave);
	});
	return lineas;
}

/* El cuerpo y las cabeceras de una lista; `cortadas` > 0 lo dice en `x-edl-truncated`. */
export async function respuestaTextoEdl(clave: string, generar: () => Promise<string[]>) {
	const { lineas, cortadas } = await lineasEdl(clave, generar);
	const headers: Record<string, string> = {
		'cache-control': 'no-store',
		'content-type': 'text/plain; charset=utf-8'
	};
	if (cortadas > 0) headers['x-edl-truncated'] = String(cortadas);
	return { cuerpo: lineas.join('\n') + '\n', headers };
}

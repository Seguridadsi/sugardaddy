// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El CSV de la descarga de eventos (routes/events/csv), aparte para probarlo
 * sin base de datos ni red. Lleva las mismas columnas que la tabla de Eventos
 * y, además, la geolocalización que ya se ve en pantalla (país, operador, ASN y
 * Tor): quien exporta a una hoja de cálculo no pierde ese dato. La geo la
 * resuelve el servidor con las bases locales (geo()/ipsTor()); aquí solo se
 * arma el texto.
 */
import { NOMBRE_CLASE, type ClaseQuien } from '#lib/quien-es.ts';
import type { Geo } from './geo';
import type { eventosPlanos } from './consultas';

/* Una fila tal cual la da eventosPlanos (sin repetir su forma a mano). */
export type FilaEvento = Awaited<ReturnType<typeof eventosPlanos>>[number];

/*
 * Escapa un campo de CSV: comillas dobladas y entrecomillado si hay coma, salto
 * o comilla. Previene además la inyección de fórmulas en hojas de cálculo.
 */
export function csvCampo(v: unknown): string {
	let t = v === null || v === undefined ? '' : String(v);
	if (/^[=+\-@\t\r]/.test(t)) t = "'" + t;
	/*
	 * También con punto y coma o tabulador: un Excel en español abre el CSV con «;» de
	 * separador, y un «;=1+1;» sin comillas acababa en una celda con la fórmula =1+1.
	 */
	return /[",;\t\n\r]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t;
}

export const CABECERA_CSV_EVENTOS = [
	'when',
	'severity',
	'sensor',
	'honeypot',
	'module',
	'type',
	'action',
	'ip',
	'country',
	'organization',
	'asn',
	'tor',
	'username',
	/* Enmascarada (P*****d1): el CSV no saca credenciales (credenciales-protegidas.ts). */
	'password_masked',
	'connection_established',
	'alert',
	'test',
	'scanner',
	'triage',
	/* Quién hay al otro lado: una pista sacada de lo que mandó, no una prueba. */
	'attacker_type',
	'attacker_name'
] as const;

/* Una línea del CSV (sin salto de línea) para el evento. */
export function lineaCsvEvento(
	f: FilaEvento,
	nombres: Record<string, string>,
	geos: Record<string, Geo>,
	tor: Set<string>
): string {
	const g = f.ip ? geos[f.ip] : undefined;
	return [
		f.cuando.toISOString(),
		f.severidad,
		f.sensor,
		nombres[f.trampa] ?? f.trampa,
		f.modulo,
		f.tipo,
		f.accion,
		f.ip ?? '',
		g?.pais ?? '',
		g?.organizacion ?? '',
		g?.asn ?? '',
		f.ip && tor.has(f.ip) ? 'yes' : 'no',
		f.usuario ?? '',
		f.contrasena ?? '',
		f.conexionEstablecida ? 'yes' : 'no',
		f.alerta ?? '',
		f.prueba ? 'yes' : 'no',
		f.escaner ?? '',
		f.triaje ?? '',
		f.atacanteClase ? (NOMBRE_CLASE[f.atacanteClase as ClaseQuien] ?? '') : '',
		f.atacante ?? ''
	]
		.map(csvCampo)
		.join(',');
}

/*
 * El CSV entero: cabecera + una línea por evento, con BOM (para que Excel lea
 * bien el UTF-8) y CRLF. `geos` es por IP (lo que devuelve geo()) y `tor` el
 * conjunto de IPs que son nodo de salida de Tor; una IP sin geo deja esas
 * celdas vacías.
 */
export function construirCsvEventos(
	filas: FilaEvento[],
	nombres: Record<string, string>,
	geos: Record<string, Geo>,
	tor: Set<string>
): string {
	const lineas = [CABECERA_CSV_EVENTOS.join(',')];
	for (const f of filas) lineas.push(lineaCsvEvento(f, nombres, geos, tor));
	/* BOM para que Excel abra el UTF-8 bien; CRLF por costumbre de CSV. */
	return '\ufeff' + lineas.join('\r\n') + '\r\n';
}

/* Tope de lo que se escribe en una descarga: por bytes, no por filas (un evento pesa de 1 a 64 KB). */
export const TOPE_BYTES_CSV = 200 * 1024 * 1024;

/* La última línea cuando se corta por el tope: una sola celda, fácil de ver y de filtrar. */
export const AVISO_CSV_CORTADO =
	'# The export reached the size limit and was cut here. Narrow the filters (dates, honeypot, source) to get the rest.';

/*
 * La última línea cuando un lote tardó más que su tope de tiempo (TOPE_LOTE_EXPORTACION_MS,
 * consultas.ts) y la base lo cortó: lo escrito hasta ahí es válido, pero faltan eventos.
 */
export const AVISO_CSV_LENTO =
	'# The export stopped here: a database query took longer than 60 seconds and was cancelled. The rows above are valid but incomplete. Narrow the filters (dates, honeypot, source, search text) and export again.';

/* Lo que lanza una lectura cortada por tiempo (BusquedaLenta, consultas.ts), sin importarla. */
const esLenta = (e: unknown) => e instanceof Error && e.name === 'BusquedaLenta';

/* Cuántas IP distintas se recuerdan para no buscar su geo dos veces (acota la memoria). */
const IP_RECORDADAS = 50_000;

export type ResumenCsv = {
	eventos: number;
	bytes: number;
	cortado: boolean;
	/* Un lote pasó del tope de tiempo de la base: el fichero acaba con AVISO_CSV_LENTO. */
	lento: boolean;
	/* La descarga se interrumpió (el cliente colgó o falló la lectura). */
	interrumpido: boolean;
};

/*
 * El mismo CSV, pero a un flujo: cada lote de eventos se escribe cuando se lee y la memoria no
 * crece con el número de eventos. `lotes` son los eventos de a mil (consultas.ts); la geo se
 * resuelve por lote. Al pasar `maxBytes` se escribe AVISO_CSV_CORTADO y se para. `alTerminar`
 * recibe el resumen una sola vez (para la auditoría), también si se interrumpe. Si un lote lanza
 * BusquedaLenta se escribe AVISO_CSV_LENTO y se cierra (el fichero queda válido, pero incompleto).
 */
export function flujoCsvEventos(opciones: {
	lotes: AsyncIterable<FilaEvento[]>;
	nombres: Record<string, string>;
	geoDe: (ip: string) => Geo | null | undefined;
	tor: Set<string>;
	maxBytes?: number;
	alTerminar?: (r: ResumenCsv) => void | Promise<void>;
}): ReadableStream<Uint8Array> {
	const { nombres, geoDe, tor, maxBytes = TOPE_BYTES_CSV } = opciones;
	const iterador = opciones.lotes[Symbol.asyncIterator]();
	const codificar = new TextEncoder();
	const geos: Record<string, Geo> = {};
	const vistas = new Set<string>();
	const r: ResumenCsv = { eventos: 0, bytes: 0, cortado: false, lento: false, interrumpido: false };
	let cabecera = false;
	let hecho = false;
	const terminar = async () => {
		if (hecho) return;
		hecho = true;
		await opciones.alTerminar?.(r);
	};
	const escribir = (controller: ReadableStreamDefaultController<Uint8Array>, texto: string) => {
		const b = codificar.encode(texto);
		r.bytes += b.length;
		controller.enqueue(b);
	};
	return new ReadableStream<Uint8Array>({
		async pull(controller) {
			try {
				if (!cabecera) {
					cabecera = true;
					escribir(controller, '\ufeff' + CABECERA_CSV_EVENTOS.join(',') + '\r\n');
				}
				const { value: lote, done } = await iterador.next();
				if (done) {
					controller.close();
					await terminar();
					return;
				}
				if (vistas.size > IP_RECORDADAS) {
					vistas.clear();
					for (const k of Object.keys(geos)) delete geos[k];
				}
				for (const f of lote) {
					if (f.ip && !vistas.has(f.ip)) {
						vistas.add(f.ip);
						const g = geoDe(f.ip);
						if (g) geos[f.ip] = g;
					}
				}
				let texto = '';
				let acumulado = r.bytes;
				for (const f of lote) {
					const linea = lineaCsvEvento(f, nombres, geos, tor) + '\r\n';
					const largo = codificar.encode(linea).length;
					if (acumulado + largo > maxBytes) {
						r.cortado = true;
						break;
					}
					texto += linea;
					acumulado += largo;
					r.eventos++;
				}
				if (texto) escribir(controller, texto);
				if (r.cortado) {
					escribir(controller, AVISO_CSV_CORTADO + '\r\n');
					await iterador.return?.(undefined);
					controller.close();
					await terminar();
				}
			} catch (e) {
				if (esLenta(e)) {
					/* Se cierra bien, con la línea que lo dice, igual que al pasar el tope de tamaño. */
					r.lento = true;
					escribir(controller, AVISO_CSV_LENTO + '\r\n');
					await iterador.return?.(undefined);
					controller.close();
					await terminar();
					return;
				}
				r.interrumpido = true;
				await terminar();
				controller.error(e);
			}
		},
		async cancel() {
			r.interrumpido = true;
			await iterador.return?.(undefined);
			await terminar();
		}
	});
}

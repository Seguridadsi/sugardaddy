// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El CSV de la descarga de eventos, sin base de datos ni bases de geo: se le
 * pasan las filas, la geo por IP y el conjunto Tor como datos.
 */
import { describe, expect, it } from 'vitest';
import {
	AVISO_CSV_CORTADO,
	AVISO_CSV_LENTO,
	CABECERA_CSV_EVENTOS,
	construirCsvEventos,
	csvCampo,
	flujoCsvEventos,
	type FilaEvento,
	type ResumenCsv
} from './csv-eventos';

const fila = (f: Partial<FilaEvento>): FilaEvento =>
	({
		cuando: new Date('2026-11-01T10:00:00.000Z'),
		severidad: 'alta',
		sensor: 'S1',
		trampa: 'ssh',
		modulo: 'cowrie',
		tipo: 'contenedor',
		accion: 'autenticacion',
		ip: null,
		usuario: null,
		contrasena: null,
		conexionEstablecida: true,
		alerta: null,
		prueba: false,
		triaje: null,
		...f
	}) as unknown as FilaEvento;

const nombres = { ssh: 'SSH de RRHH' };

describe('construirCsvEventos', () => {
	it('la cabecera lleva geo (pais, organizacion, asn, tor) justo tras ip', () => {
		const cols = CABECERA_CSV_EVENTOS;
		const i = cols.indexOf('ip');
		expect(cols.slice(i, i + 5)).toEqual(['ip', 'country', 'organization', 'asn', 'tor']);
		const csv = construirCsvEventos([], nombres, {}, new Set());
		expect(csv.startsWith('﻿')).toBe(true);
		expect(csv.split('\r\n')[0]).toBe('﻿' + cols.join(','));
	});

	it('rellena país/operador/ASN/Tor por IP', () => {
		const geos = {
			'8.8.8.8': { pais: 'US', asn: 15169, organizacion: 'Google LLC', region: null }
		};
		const csv = construirCsvEventos(
			[fila({ ip: '8.8.8.8', usuario: 'root' })],
			nombres,
			geos,
			new Set(['8.8.8.8'])
		);
		const campos = csv.trim().split('\r\n')[1].split(',');
		const c = CABECERA_CSV_EVENTOS;
		expect(campos[c.indexOf('ip')]).toBe('8.8.8.8');
		expect(campos[c.indexOf('country')]).toBe('US');
		expect(campos[c.indexOf('organization')]).toBe('Google LLC');
		expect(campos[c.indexOf('asn')]).toBe('15169');
		expect(campos[c.indexOf('tor')]).toBe('yes');
		expect(campos[c.indexOf('honeypot')]).toBe('SSH de RRHH');
	});

	it('una IP sin geo deja esas celdas vacías y tor en no', () => {
		const csv = construirCsvEventos([fila({ ip: '203.0.113.9' })], nombres, {}, new Set());
		const c = CABECERA_CSV_EVENTOS;
		const campos = csv.trim().split('\r\n')[1].split(',');
		expect(campos[c.indexOf('country')]).toBe('');
		expect(campos[c.indexOf('organization')]).toBe('');
		expect(campos[c.indexOf('asn')]).toBe('');
		expect(campos[c.indexOf('tor')]).toBe('no');
	});

	it('sigue escapando la inyección de fórmulas en el operador', () => {
		const geos = {
			'1.2.3.4': { pais: 'ZZ', asn: 1, organizacion: '=HYPERLINK("http://x")', region: null }
		};
		const csv = construirCsvEventos([fila({ ip: '1.2.3.4' })], nombres, geos, new Set());
		expect(csv).toContain('"\'=HYPERLINK(""http://x"")"');
	});

	it('csvCampo antepone comilla a lo que empieza por =,+,-,@ (y solo entrecomilla si hace falta)', () => {
		expect(csvCampo('=1+1')).toBe("'=1+1");
		expect(csvCampo('=1,2')).toBe('"\'=1,2"');
		expect(csvCampo('normal')).toBe('normal');
	});
});

async function leer(flujo: ReadableStream<Uint8Array>) {
	/* Con el BOM: Response.text() lo quita. */
	return new TextDecoder('utf-8', { ignoreBOM: true }).decode(
		await new Response(flujo).arrayBuffer()
	);
}
async function* losLotes(lotes: FilaEvento[][]) {
	for (const l of lotes) yield l;
}

describe('flujoCsvEventos', () => {
	const filas = Array.from({ length: 25 }, (_, i) =>
		fila({
			ip: `203.0.113.${(i % 5) + 1}`,
			usuario: `u${i}`,
			cuando: new Date(Date.UTC(2026, 10, 1, 10, i))
		})
	);
	const aLotes = (n: number) =>
		Array.from({ length: Math.ceil(filas.length / n) }, (_, i) => filas.slice(i * n, i * n + n));

	it('sale byte a byte igual que el CSV de una vez, lleve los lotes que lleve', async () => {
		const geos = { '203.0.113.2': { pais: 'ES', organizacion: 'Org', asn: 64500 } };
		const tor = new Set(['203.0.113.3']);
		const esperado = construirCsvEventos(filas, nombres, geos as never, tor);
		for (const n of [1, 7, 25, 100]) {
			const csv = await leer(
				flujoCsvEventos({
					lotes: losLotes(aLotes(n)),
					nombres,
					geoDe: (ip) => (geos as unknown as Record<string, never>)[ip],
					tor
				})
			);
			expect(csv).toBe(esperado);
		}
	});

	it('sin eventos: solo la cabecera; y resuelve la geo una vez por IP', async () => {
		let resumen: ResumenCsv | undefined;
		const vacio = await leer(
			flujoCsvEventos({
				lotes: losLotes([]),
				nombres,
				geoDe: () => null,
				tor: new Set(),
				alTerminar: (r) => void (resumen = r)
			})
		);
		expect(vacio).toBe('\ufeff' + CABECERA_CSV_EVENTOS.join(',') + '\r\n');
		expect(resumen).toMatchObject({
			eventos: 0,
			cortado: false,
			lento: false,
			interrumpido: false
		});

		const llamadas: string[] = [];
		await leer(
			flujoCsvEventos({
				lotes: losLotes(aLotes(4)),
				nombres,
				geoDe: (ip) => (llamadas.push(ip), null),
				tor: new Set()
			})
		);
		expect(llamadas.sort()).toEqual([
			'203.0.113.1',
			'203.0.113.2',
			'203.0.113.3',
			'203.0.113.4',
			'203.0.113.5'
		]);
	});

	it('al pasar el tope de bytes corta en una línea entera, avisa en la última y lo dice el resumen', async () => {
		const una = construirCsvEventos([filas[0]], nombres, {}, new Set());
		const cabecera = construirCsvEventos([], nombres, {}, new Set());
		const lineaBytes =
			new TextEncoder().encode(una).length - new TextEncoder().encode(cabecera).length;
		const tope = new TextEncoder().encode(cabecera).length + lineaBytes * 3 + 5;
		let resumen: ResumenCsv | undefined;
		let pedidos = 0;
		async function* contando() {
			for (const l of aLotes(2)) {
				pedidos++;
				yield l;
			}
		}
		const csv = await leer(
			flujoCsvEventos({
				lotes: contando(),
				nombres,
				geoDe: () => null,
				tor: new Set(),
				maxBytes: tope,
				alTerminar: (r) => void (resumen = r)
			})
		);
		const lineas = csv.split('\r\n').filter(Boolean);
		/* Cabecera, 3 eventos y el aviso. */
		expect(lineas).toHaveLength(5);
		expect(lineas.at(-1)).toBe(AVISO_CSV_CORTADO);
		expect(resumen).toMatchObject({ eventos: 3, cortado: true, interrumpido: false });
		/* No siguió leyendo lotes que no iba a escribir. */
		expect(pedidos).toBe(2);
	});

	it('si un lote pasa del tope de tiempo, el fichero acaba con su línea de aviso, queda válido y lo dice el resumen', async () => {
		let cerrada = false;
		async function* lenta() {
			try {
				yield filas.slice(0, 2);
				const e = new Error('search timed out');
				e.name = 'BusquedaLenta';
				throw e;
			} finally {
				cerrada = true;
			}
		}
		const avisos: ResumenCsv[] = [];
		const csv = await leer(
			flujoCsvEventos({
				lotes: lenta(),
				nombres,
				geoDe: () => null,
				tor: new Set(),
				alTerminar: (r) => void avisos.push({ ...r })
			})
		);
		const lineas = csv.split('\r\n').filter(Boolean);
		/* Cabecera, 2 eventos y el aviso. */
		expect(lineas).toHaveLength(4);
		expect(lineas.at(-1)).toBe(AVISO_CSV_LENTO);
		expect(csv.endsWith('\r\n')).toBe(true);
		expect(cerrada).toBe(true);
		expect(avisos).toHaveLength(1);
		expect(avisos[0]).toMatchObject({
			eventos: 2,
			cortado: false,
			lento: true,
			interrumpido: false
		});
	});

	it('si el cliente cuelga, cierra la lectura y avisa una sola vez; si la lectura falla, el flujo falla', async () => {
		let cerrada = false;
		async function* infinita() {
			try {
				for (;;) yield filas.slice(0, 3);
			} finally {
				cerrada = true;
			}
		}
		const avisos: ResumenCsv[] = [];
		const flujo = flujoCsvEventos({
			lotes: infinita(),
			nombres,
			geoDe: () => null,
			tor: new Set(),
			alTerminar: (r) => void avisos.push({ ...r })
		});
		const lector = flujo.getReader();
		await lector.read();
		await lector.cancel();
		expect(cerrada).toBe(true);
		expect(avisos).toHaveLength(1);
		expect(avisos[0].interrumpido).toBe(true);

		async function* rota() {
			yield filas.slice(0, 2);
			throw new Error('base caída');
		}
		let resumen: ResumenCsv | undefined;
		await expect(
			leer(
				flujoCsvEventos({
					lotes: rota(),
					nombres,
					geoDe: () => null,
					tor: new Set(),
					alTerminar: (r) => void (resumen = r)
				})
			)
		).rejects.toThrow('base caída');
		expect(resumen).toMatchObject({ eventos: 2, interrumpido: true });
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La lista global con respuesta condicional, contra una base de verdad (DATABASE_URL del
 * entorno o de .env; si no hay, se salta) y una central simulada: 200 con ETag, 304, sin ETag
 * (central anterior), ETag cambiado y lista corrupta.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

let hayBase = false;
try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
	hayBase = !!process.env.DATABASE_URL;
} catch {
	hayBase = false;
}
process.env.LISTA_COMUN_TOPE_DIA = '2';
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { retirarListaGlobal, edl } = hayBase ? await import('./inteligencia') : ({} as never);
const { recibirListaGlobal, etagParaEnviar, olvidarEtagLista } = hayBase
	? await import('./lista-condicional')
	: ({} as never);
const { limpiarEtag: limpiarPuro } = await import('./lista-condicional-puro');
const { firmarLista, generarClaves } = await import('@sugardaddy/canal');
const { eq } = await import('drizzle-orm');

const panel = generarClaves();
const firmada = (valores: string[], vida = 4 * 3600_000) =>
	firmarLista(panel.privada, {
		version: 1,
		emitida: new Date().toISOString(),
		caduca: new Date(Date.now() + vida).toISOString(),
		indicadores: valores.map((valor) => ({
			valor,
			clase: 'ip' as const,
			motivo: 'Touched a fake service',
			caduca: new Date(Date.now() + 7 * 86_400_000).toISOString()
		}))
	});
const AHORA = new Date();
const dos = ['185.220.101.1', '185.220.101.2'];

/* Una central simulada: lo que contesta y las cabeceras que le llegaron. */
function central(...respuestas: Response[]) {
	const vistas: Record<string, string>[] = [];
	const pedir = async (cabeceras: Record<string, string>) => {
		vistas.push(cabeceras);
		return respuestas[Math.min(vistas.length, respuestas.length) - 1].clone();
	};
	return { pedir, vistas };
}
const con = (cuerpo: unknown, etag?: string) =>
	new Response(typeof cuerpo === 'string' ? cuerpo : JSON.stringify(cuerpo), {
		status: 200,
		headers: etag ? { etag: `"${etag}"` } : {}
	});
const sinCambios = () => new Response(null, { status: 304, headers: { etag: '"v1"' } });
const recibir = (pedir: (c: Record<string, string>) => Promise<Response>, ahora = AHORA) =>
	recibirListaGlobal(pedir, panel.publica, 'prueba', ahora);

describe('el ETag de la lista global', () => {
	it('se limpia de comillas y de W/, y se rechaza lo que no es un valor sensato', () => {
		expect(limpiarPuro('"abc123"')).toBe('abc123');
		expect(limpiarPuro('W/"abc123"')).toBe('abc123');
		expect(limpiarPuro('')).toBeNull();
		expect(limpiarPuro(null)).toBeNull();
		expect(limpiarPuro('con espacio')).toBeNull();
		expect(limpiarPuro('x'.repeat(81))).toBeNull();
		/* Un panel hostil: saltos de línea, tabuladores, NUL, no ASCII o enorme no pasan a una cabecera. */
		for (const malo of [
			'a\r\nX-Evil: 1',
			'a\nb',
			'a\tb',
			'a\0b',
			'ñandú',
			'\r\n',
			'x'.repeat(5000)
		])
			expect(limpiarPuro(malo)).toBeNull();
	});
});

describe.skipIf(!hayBase)('la lista global condicional', () => {
	const limpiar = async () => {
		await retirarListaGlobal();
		await olvidarEtagLista();
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'lista-comun-cupo'));
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'cortafuegos-anfitrion'));
	};
	beforeEach(limpiar);
	afterAll(limpiar);

	it('la primera vez pide entera, guarda el ETag y la siguiente pregunta con él y acepta el 304', async () => {
		const c = central(con(firmada(dos), 'v1'), sinCambios());
		expect(await recibir(c.pedir)).toBe('aplicada');
		expect(c.vistas[0]).toEqual({});
		expect(await etagParaEnviar(AHORA)).toBe('v1');
		expect(await edl()).toEqual(expect.arrayContaining(dos));

		expect(await recibir(c.pedir)).toBe('sin-cambios');
		expect(c.vistas[1]).toEqual({ 'if-none-match': '"v1"' });
		/* Un 304 no toca lo aplicado. */
		expect(await edl()).toEqual(expect.arrayContaining(dos));
		expect(await etagParaEnviar(AHORA)).toBe('v1');
	});

	it('con un ETag distinto, la central manda la lista nueva y se queda con el nuevo', async () => {
		const c = central(con(firmada(dos), 'v1'), con(firmada(['185.220.101.1']), 'v2'), sinCambios());
		await recibir(c.pedir);
		expect(await recibir(c.pedir)).toBe('aplicada');
		expect(c.vistas[1]).toEqual({ 'if-none-match': '"v1"' });
		expect(await etagParaEnviar(AHORA)).toBe('v2');
		/* El panel quitó una: ya no está. */
		expect(await edl()).toContain('185.220.101.1');
		expect(await edl()).not.toContain('185.220.101.2');
	});

	it('una central sin ETag (anterior) funciona como siempre: nada que guardar, lista entera cada vez', async () => {
		const c = central(con(firmada(dos)));
		expect(await recibir(c.pedir)).toBe('aplicada');
		expect(await recibir(c.pedir)).toBe('aplicada');
		expect(c.vistas).toEqual([{}, {}]);
		expect(await etagParaEnviar(AHORA)).toBeNull();
		expect(await edl()).toEqual(expect.arrayContaining(dos));
	});

	it('una central que ignora If-None-Match y manda 200 no rompe nada', async () => {
		const c = central(con(firmada(dos), 'v1'));
		await recibir(c.pedir);
		expect(await recibir(c.pedir)).toBe('aplicada');
		expect(c.vistas[1]).toEqual({ 'if-none-match': '"v1"' });
	});

	it('una lista corrupta no guarda ETag y olvida el anterior', async () => {
		const c = central(con(firmada(dos), 'v1'), con({ lista: 'basura', firma: 'x' }, 'v2'));
		await recibir(c.pedir);
		expect(await etagParaEnviar(AHORA)).toBe('v1');
		await recibir(c.pedir);
		expect(await etagParaEnviar(AHORA)).toBeNull();

		const c2 = central(con('esto no es JSON', 'v3'));
		await expect(recibir(c2.pedir)).rejects.toThrow(/not readable/);
		expect(await etagParaEnviar(AHORA)).toBeNull();
		/* Sin ETag guardado, la siguiente vuelta pide entera. */
		const c3 = central(con(firmada(dos), 'v4'));
		await recibir(c3.pedir);
		expect(c3.vistas[0]).toEqual({});
	});

	it('una lista firmada por otro panel no se aplica ni guarda ETag', async () => {
		const otro = generarClaves();
		const ajena = firmarLista(otro.privada, {
			version: 1,
			emitida: new Date().toISOString(),
			caduca: new Date(Date.now() + 3600_000).toISOString(),
			indicadores: []
		});
		await recibir(central(con(ajena, 'v9')).pedir);
		expect(await etagParaEnviar(AHORA)).toBeNull();
	});

	it('si el nodo cambia de panel o de nombre, un ETag guardado de otro no se manda', async () => {
		const c = central(con(firmada(dos), 'v1'));
		await recibir(c.pedir);
		const otroPanel = generarClaves();
		/* Mismo panel y nodo: sí. */
		const mismo = central(sinCambios());
		await recibirListaGlobal(mismo.pedir, panel.publica, 'prueba', AHORA);
		expect(mismo.vistas[0]).toEqual({ 'if-none-match': '"v1"' });
		/* Otro panel: pide entera (el 200 lo rechaza por firma, pero no se fía de un 304 ajeno). */
		const ajeno = central(con(firmada(dos), 'v1'));
		await recibirListaGlobal(ajeno.pedir, otroPanel.publica, 'prueba', AHORA);
		expect(ajeno.vistas[0]).toEqual({});
		await olvidarEtagLista();
		await recibir(central(con(firmada(dos), 'v1')).pedir);
		/* Otro nodo (alta nueva) con el mismo panel: también entera. */
		const nuevo = central(con(firmada(dos), 'v1'));
		await recibirListaGlobal(nuevo.pedir, panel.publica, 'nodo-nuevo', AHORA);
		expect(nuevo.vistas[0]).toEqual({});
	});

	it('un fallo de la central (500) no cambia nada y se lanza como antes', async () => {
		const c = central(con(firmada(dos), 'v1'), new Response('no', { status: 500 }));
		await recibir(c.pedir);
		await expect(recibir(c.pedir)).rejects.toThrow(/500/);
		expect(await etagParaEnviar(AHORA)).toBe('v1');
	});

	it('con la lista guardada cerca de caducar, no manda la cabecera', async () => {
		const c = central(con(firmada(dos, 30 * 60_000), 'v1'), con(firmada(dos), 'v2'));
		await recibir(c.pedir);
		/* Le queda media hora: menos que el margen. */
		expect(await etagParaEnviar(AHORA)).toBeNull();
		await recibir(c.pedir);
		expect(c.vistas[1]).toEqual({});
		expect(await etagParaEnviar(AHORA)).toBe('v2');
		/* Y lo mismo con el reloj avanzado hasta el margen. */
		expect(await etagParaEnviar(new Date(AHORA.getTime() + 3.5 * 3600_000))).toBeNull();
	});

	it('si algo espera el tope diario, no guarda ETag: un 304 no volvería a aplicarla', async () => {
		const seis = Array.from({ length: 6 }, (_, i) => `185.220.101.${i + 1}`);
		const c = central(con(firmada(seis), 'v1'));
		await recibir(c.pedir);
		expect(await etagParaEnviar(AHORA)).toBeNull();
		await recibir(c.pedir);
		expect(c.vistas[1]).toEqual({});
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { createPrivateKey, sign } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { generarClaves, huellaFichaProducto } from '@sugardaddy/canal';
import {
	_probar,
	conFichas,
	fichaDe,
	opcionesDeProducto,
	porCanal,
	productosDisponibles,
	type Almacen,
	type Guardada
} from './fichas-productos';

const panel = generarClaves();
const firmar = (texto: string, privada = panel.privada) =>
	sign(
		null,
		Buffer.from(texto),
		createPrivateKey({ key: Buffer.from(privada, 'base64'), format: 'der', type: 'pkcs8' })
	).toString('base64');
const ficha = (id: string, cuerpo = 'root:') => ({
	formato: 1,
	id,
	producto: id,
	cabeceras: {},
	respuestas: [{ ruta: '/a', estado: 200, cuerpo }]
});
const firmada = (id: string, cuerpo?: string) => {
	const lista = JSON.stringify({
		version: 1,
		tipo: 'ficha-producto',
		emitida: 'x',
		ficha: ficha(id, cuerpo)
	});
	return { lista, firma: firmar(lista) };
};

function enMemoria() {
	let v: Record<string, Guardada> = {};
	const auditoria: string[] = [];
	const a: Almacen = {
		leer: async () => structuredClone(v),
		poner: async (x) => void (v = structuredClone(x)),
		auditar: async (_q, accion, d) =>
			void auditoria.push(`${accion} ${d.producto}${d.motivo ? `: ${d.motivo}` : ''}`)
	};
	return { a, auditoria };
}

afterEach(() => _probar(null));

describe('fichas de producto en el nodo', () => {
	it('baja la que cambia, la comprueba y la guarda; la misma huella no se vuelve a pedir', async () => {
		const m = enMemoria();
		_probar(m.a);
		const f = firmada('acme-vpn');
		const anuncio = {
			'acme-vpn': { huella: huellaFichaProducto(f.lista), nombre: 'vpn', cves: 2 }
		};
		const pedidas: string[] = [];
		const pedir = async (p: string) => (pedidas.push(p), Response.json(f));
		const o = { nodo: 'n1', anuncio, claves: [panel.publica], pedir };
		expect(await porCanal(o)).toEqual(['acme-vpn']);
		expect(await porCanal(o)).toEqual([]);
		expect(pedidas).toEqual(['acme-vpn']);
		expect(await productosDisponibles()).toEqual([
			{ producto: 'acme-vpn', nombre: 'vpn', cves: 2 }
		]);
		expect(JSON.parse(await fichaDe('acme-vpn'))).toEqual(ficha('acme-vpn'));
		expect(await fichaDe('otro')).toBe('');
		expect(await fichaDe('')).toBe('');
		expect(m.auditoria).toEqual(['Product sheet updated acme-vpn']);
	});

	it('la de otra huella, otro producto u otra firma no entra, y se espera una hora', async () => {
		const m = enMemoria();
		_probar(m.a);
		const buena = firmada('acme-vpn');
		const otra = generarClaves();
		const casos = [
			{ ...buena, lista: buena.lista },
			firmada('otro-producto'),
			{ lista: buena.lista, firma: firmar(buena.lista, otra.privada) }
		];
		const motivos = [
			'not the sheet the signed state announced',
			'not the sheet of that product',
			'sheet not signed by Central'
		];
		for (const [i, c] of casos.entries()) {
			const huella = i === 0 ? 'f'.repeat(64) : huellaFichaProducto(c.lista);
			let pedidas = 0;
			const o = {
				nodo: 'n1',
				anuncio: { 'acme-vpn': { huella, nombre: 'vpn', cves: 1 } },
				claves: [panel.publica],
				pedir: async () => (pedidas++, Response.json(c)),
				ahora: 1_000_000 * (i + 1) * 10
			};
			expect(await porCanal(o)).toEqual([]);
			expect(await porCanal({ ...o, ahora: o.ahora + 60_000 })).toEqual([]);
			expect(pedidas).toBe(1);
			expect(m.auditoria.at(-1)).toBe(`Product sheet rejected acme-vpn: ${motivos[i]}`);
		}
		expect(await productosDisponibles()).toEqual([]);
	});

	it('sin anuncio (panel que no las reparte) no toca nada', async () => {
		_probar(enMemoria().a);
		const pedir = async () => {
			throw new Error('no');
		};
		expect(await porCanal({ nodo: 'n1', anuncio: null, claves: [], pedir })).toEqual([]);
		expect(await porCanal({ nodo: 'n1', anuncio: undefined, claves: [], pedir })).toEqual([]);
	});
});

describe('la ficha en la trampa', () => {
	it('x-ficha se rellena con la del producto elegido y pisa lo que llegue; x-producto ofrece las que hay', async () => {
		const m = enMemoria();
		_probar(m.a);
		const f = firmada('acme-vpn');
		await porCanal({
			nodo: 'n1',
			anuncio: { 'acme-vpn': { huella: huellaFichaProducto(f.lista), nombre: 'vpn', cves: 3 } },
			claves: [panel.publica],
			pedir: async () => Response.json(f)
		});
		const props = {
			producto: { type: 'string', 'x-producto': true },
			ficha: { type: 'string', 'x-ficha': 'producto' },
			otro: { type: 'string' }
		};
		const con = await conFichas(props, { producto: 'acme-vpn', ficha: 'colado', otro: 'x' });
		expect(JSON.parse(con.ficha)).toEqual(ficha('acme-vpn'));
		expect(con.otro).toBe('x');
		expect(await conFichas(props, { producto: '', ficha: 'colado' })).toEqual({
			producto: '',
			ficha: ''
		});
		expect(await conFichas(props, { producto: 'no-esta', ficha: '' })).toMatchObject({ ficha: '' });
		expect(await opcionesDeProducto({ parametros: { properties: props } })).toEqual({
			producto: [
				{ id: 'acme-vpn', nombre: 'acme-vpn (3 CVEs)', destino: '', motivo: null, externa: false }
			]
		});
		expect(await opcionesDeProducto({ parametros: { properties: { otro: {} } } })).toEqual({});
	});
});

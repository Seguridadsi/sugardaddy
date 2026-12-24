// SPDX-License-Identifier: AGPL-3.0-only
import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { abrirMarca, buscarMarca, claveDeTrampa, huellaVisitante, marcar } from './marca-secretos';
import { ceboSinClave, contextoDeCebo, usoDeMiga } from './contexto-cebo';
import { direccionConPuerto, migaDeTrampa } from './migas';
import { construirMundo } from './mundo';

const migas = [
	{ id: 't1', modulo: 'cowrie', direccion: '10.0.0.5', puerto: 2222 },
	{ id: 't2', modulo: 'mysql', direccion: '10.0.0.5', puerto: 3306 },
	{ id: 't3', modulo: 'smb', direccion: 'fd00::7', puerto: 445 }
];
const nodo = randomBytes(32);
const base = {
	trampa: 'cebo-1',
	destino: 'srv-1',
	dominio: 'acme.es',
	semilla: 's1',
	migas
};

describe('el contexto de los ficheros cebo', () => {
	it('la marca y el acceso son marcas de la trampa del fichero, para el destino donde se deja', () => {
		const c = contextoDeCebo({ ...base, claveNodo: nodo });
		const k = claveDeTrampa(nodo, 'cebo-1');
		expect(c.marca).toMatch(/^[0-9a-f]{32}$/);
		expect(c.acceso).toMatch(/^engk_[0-9a-f]{32}$/);
		const huella = huellaVisitante(k, 'destino:srv-1');
		expect(abrirMarca(k, c.marca!)).toBe(huella);
		expect(abrirMarca(k, c.acceso!.slice(5))).toBe(huella);
		expect(c.marca).not.toBe(c.acceso!.slice(5));
		/* Otro destino o la clave de otra trampa dan otro valor. */
		expect(contextoDeCebo({ ...base, destino: 'srv-2', claveNodo: nodo }).marca).not.toBe(c.marca);
		expect(abrirMarca(claveDeTrampa(nodo, 'otra'), c.marca!)).toBeNull();
		/* La consola la reconoce en el evento de otra trampa y dice cuál la dio. */
		const claves = new Map([['cebo-1', k]]);
		expect(buscarMarca(`{"password":"${c.acceso!.slice(5)}"}`, claves)).toMatchObject({
			trampa: 'cebo-1',
			visitante: huella
		});
	});

	it('mundo.equipos y migas nombran las mismas trampas, con los accesos del mundo y Tmp- marcados', () => {
		const c = contextoDeCebo({ ...base, claveNodo: nodo });
		const mundo = construirMundo({ ...base, propia: 'cebo-1', perimetro: false });
		const lineas = c.mundo.equipos.split('; ');
		expect(lineas).toHaveLength(3);
		expect(c.mundo.dominio).toBe('acme.es');
		for (const e of mundo.equipos) {
			const lugar = direccionConPuerto(e.direccion, e.puerto);
			expect(lineas).toContain(
				`${e.nombre} (${lugar}, ${e.clase}): user ${e.usuario}, password ${e.clave}`
			);
		}
		const k = claveDeTrampa(nodo, 'cebo-1');
		const dadas = c.migas.split('; ');
		expect(dadas).toHaveLength(3);
		for (const m of migas) {
			const e = mundo.equipos.find((x) => x.direccion === m.direccion && x.puerto === m.puerto)!;
			const lugar = direccionConPuerto(m.direccion, m.puerto);
			const esperado = marcar(k, 'destino:srv-1', usoDeMiga(m.modulo, m.direccion, m.puerto));
			expect(dadas).toContain(`${e.nombre} (${lugar}): user ${e.usuario}, Tmp-${esperado}`);
			/* Una trampa de destino aceptaría ese Tmp-, y la consola lo enlaza con este fichero. */
			expect(buscarMarca(`Tmp-${esperado}`, new Map([['cebo-1', k]]))?.trampa).toBe('cebo-1');
		}
	});

	it('el uso de una miga es el de accesoMiga de las trampas, con la IPv6 entre corchetes', () => {
		expect(usoDeMiga('mysql', '10.0.0.5', 3306)).toBe('miga\0mysql\x0010.0.0.5:3306');
		expect(usoDeMiga('smb', 'fd00::7', 445)).toBe('miga\0smb\0[fd00::7]:445');
	});

	it('sin clave del nodo no hay marca, acceso ni Tmp-', () => {
		const a = contextoDeCebo({ ...base, claveNodo: null });
		expect(a.marca).toBeUndefined();
		expect(a.acceso).toBeUndefined();
		expect(a.migas).toBe('');
		expect(a.migas).not.toContain('Tmp-');
		expect(a.mundo.equipos).not.toBe('');
	});

	it('sin clave del nodo no se genera el fichero que lleva marca, acceso o migas', () => {
		for (const v of ['marca', 'acceso', 'migas']) expect(ceboSinClave([v], null)).toBe(true);
		expect(ceboSinClave(['marca'], nodo)).toBe(false);
		expect(ceboSinClave(['mundo.equipos', 'mundo.dominio'], null)).toBe(false);
	});

	it('sin trampas de contenedor, todo vacío salvo el dominio', () => {
		const c = contextoDeCebo({ ...base, migas: [], claveNodo: nodo });
		expect(c.migas).toBe('');
		expect(c.mundo).toEqual({ equipos: '', dominio: 'acme.es' });
		expect(
			contextoDeCebo({ ...base, migas: [], dominio: null, claveNodo: null }).mundo.dominio
		).toBe('corp.local');
	});

	it('el mismo mundo con otro orden de entrada y con tope de equipos', () => {
		const a = contextoDeCebo({ ...base, claveNodo: nodo });
		const b = contextoDeCebo({ ...base, migas: [...migas].reverse(), claveNodo: nodo });
		expect(b).toEqual(a);
		const muchas = Array.from({ length: 20 }, (_, i) => ({
			id: `m${String(i).padStart(2, '0')}`,
			modulo: 'mysql',
			direccion: '10.0.0.5',
			puerto: 3000 + i
		}));
		expect(
			contextoDeCebo({ ...base, migas: muchas, claveNodo: nodo }).migas.split('; ')
		).toHaveLength(12);
	});

	it('los valores caben en una línea sin saltos y sin comillas que rompan un cebo', () => {
		const c = contextoDeCebo({ ...base, claveNodo: nodo });
		for (const v of [c.migas, c.mundo.equipos]) {
			expect(v).not.toMatch(/[\n\r"'`\\]/);
		}
	});
});

describe('la miga de una trampa', () => {
	const puertos = [{ expuesto: '${puertoSsh}', protocolo: 'tcp' }];
	const o = {
		id: 't1',
		modulo: 'cowrie',
		escucha: null,
		ipMaquina: '10.0.0.5',
		red: undefined,
		puertos,
		parametros: { puertoSsh: 2222 }
	};

	it('usa su escucha, o la IP de la máquina, y el primer puerto TCP', () => {
		expect(migaDeTrampa(o)).toEqual({
			id: 't1',
			modulo: 'cowrie',
			direccion: '10.0.0.5',
			puerto: 2222
		});
		expect(migaDeTrampa({ ...o, escucha: '10.0.0.9' })?.direccion).toBe('10.0.0.9');
	});

	it('con su propia IP de red, sin dirección o sin puerto TCP no se nombra', () => {
		expect(migaDeTrampa({ ...o, red: { modo: 'macvlan' } })).toBeNull();
		expect(migaDeTrampa({ ...o, ipMaquina: null })).toBeNull();
		expect(migaDeTrampa({ ...o, puertos: [{ expuesto: 53, protocolo: 'udp' }] })).toBeNull();
	});
});

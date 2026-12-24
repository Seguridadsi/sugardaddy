// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import {
	claseDe,
	construirMundo,
	credencialDe,
	mundoValido,
	personas,
	textoMundo,
	usaCredencialDelMundo,
	DOMINIO_NEUTRO
} from './mundo';

const migas = [
	{ id: 't1', modulo: 'cowrie', direccion: '10.0.0.5', puerto: 2222 },
	{ id: 't2', modulo: 'mysql', direccion: '10.0.0.5', puerto: 3306 },
	{ id: 't3', modulo: 'web-vulnerable', direccion: '10.0.0.5', puerto: 33080 },
	{ id: 't4', modulo: 'consola-copias', direccion: '10.0.0.5', puerto: 9443 }
];

describe('el mundo común de las trampas', () => {
	it('es el mismo para todas: cada equipo se llama igual visto desde cualquiera', () => {
		const a = construirMundo({
			propia: 't1',
			dominio: 'acme.es',
			semilla: 's1',
			perimetro: false,
			migas
		});
		const b = construirMundo({
			propia: 't3',
			dominio: 'acme.es',
			semilla: 's1',
			perimetro: false,
			migas
		});
		const db = (m: typeof a) => m.equipos.find((e) => e.clase === 'db');
		expect(db(a)?.nombre).toBe(db(b)?.nombre);
		expect(db(a)?.nombre).toMatch(/acme|db/);
		expect(a.personas).toEqual(b.personas);
		expect(a.empresa).toBe('Acme');
		expect(a.dominio).toBe('acme.es');
	});

	it('no se incluye a sí misma y lleva dirección y puerto de verdad', () => {
		const m = construirMundo({
			propia: 't3',
			dominio: 'acme.es',
			semilla: 's1',
			perimetro: false,
			migas
		});
		expect(m.equipos.map((e) => e.clase).sort()).toEqual(['bak', 'db', 'ssh']);
		expect(m.equipos.find((e) => e.clase === 'db')).toMatchObject({
			direccion: '10.0.0.5',
			puerto: 3306
		});
	});

	it('los nombres de equipo no se repiten', () => {
		const muchas = Array.from({ length: 8 }, (_, i) => ({
			id: `m${i}`,
			modulo: 'mysql',
			direccion: '10.0.0.5',
			puerto: 3300 + i
		}));
		const m = construirMundo({
			propia: 'x',
			dominio: 'acme.es',
			semilla: 's',
			perimetro: false,
			migas: muchas
		});
		expect(new Set(m.equipos.map((e) => e.nombre)).size).toBe(8);
	});

	it('de cara a internet no lleva el dominio de la empresa', () => {
		const m = construirMundo({
			propia: 't1',
			dominio: 'acme.es',
			semilla: 's1',
			perimetro: true,
			migas
		});
		expect(m.dominio).toBe(DOMINIO_NEUTRO);
		expect(m.empresa).toBe('');
		expect(textoMundo(m)).not.toContain('acme');
	});

	it('sin dominio, también hay mundo', () => {
		const m = construirMundo({
			propia: 't1',
			dominio: null,
			semilla: 's1',
			perimetro: false,
			migas
		});
		expect(m.dominio).toBe(DOMINIO_NEUTRO);
		expect(mundoValido(textoMundo(m))).toBe(true);
	});

	it('las personas siguen una convención y cambian con la semilla', () => {
		const p = personas('s1');
		expect(p.length).toBe(6);
		expect(new Set(p.map((x) => x.usuario)).size).toBe(6);
		expect(personas('s1')).toEqual(p);
		expect(personas('otra')).not.toEqual(p);
		for (const x of p) expect(x.usuario).toMatch(/^[a-z.]+$/);
	});

	it('el texto tiene la forma cerrada que deja pasar el sensor', () => {
		const t = textoMundo(
			construirMundo({ propia: 't1', dominio: 'acme.es', semilla: 's1', perimetro: false, migas })
		);
		expect(t).toMatch(/^d=acme\.es;e=Acme;p=[^;]+;h=[^;]+;a=[^;]+$/);
		expect(mundoValido(t)).toBe(true);
		expect(mundoValido(t.replace('e=Acme', 'e=Ac;me'))).toBe(false);
		expect(mundoValido(t + ',db/x/10.0.0.1/99999999')).toBe(false);
		expect(mundoValido('d=acme.es;e=;p=;h=;a=u/c')).toBe(false);
		expect(mundoValido('d=a b;e=;p=x/Y;h=;a=u/c')).toBe(false);
		expect(mundoValido('d=acme.es;e=;p=x/Y;h=')).toBe(false);
		expect(mundoValido('d=acme.es;e=;p=x/Y;h=;a=u/c;c')).toBe(false);
		expect(mundoValido('d=acme.es;e=;p=x/Y;h=;a=u/c')).toBe(true);
	});

	it('un módulo sin clase toma una por su nombre', () => {
		expect(claseDe('mysql')).toEqual(['db', 'db']);
		expect(claseDe('trampa-rara')).toEqual(['otro', 'trampa']);
	});

	it('cada equipo lleva el acceso que su trampa acepta, y la propia el suyo', () => {
		const trampas = new Map([
			['t2', { modulo: 'mysql', parametros: { usuarioCebo: 'backup_ro' } }]
		]);
		const desdeWeb = construirMundo({
			propia: 't3',
			dominio: 'acme.es',
			semilla: 's1',
			perimetro: false,
			migas,
			trampas
		});
		const desdeDb = construirMundo({
			propia: 't2',
			dominio: 'acme.es',
			semilla: 's1',
			perimetro: false,
			migas,
			trampas
		});
		const db = desdeWeb.equipos.find((e) => e.clase === 'db')!;
		expect(db.usuario).toBe('backup_ro');
		expect(desdeDb.acceso).toEqual({ usuario: db.usuario, clave: db.clave });
		const ssh = desdeWeb.equipos.find((e) => e.clase === 'ssh')!;
		expect(ssh.usuario).toBe(desdeWeb.personas[0].usuario);
		expect(ssh.clave).toMatch(/^[A-Za-z]+\d{4}[!#*@.-]$/);
		expect(credencialDe({ id: 't1', modulo: 'cowrie', semilla: 's1' }).clave).toBe(ssh.clave);
		expect(credencialDe({ id: 't1', modulo: 'cowrie', semilla: 's2' }).clave).not.toBe(ssh.clave);
	});

	it('reconoce el uso de la credencial del mundo', () => {
		const a = { usuario: 'jgarcia', clave: 'SolMar1234!' };
		expect(usaCredencialDelMundo(a, 'jgarcia', 'SolMar1234!')).toBe(true);
		expect(usaCredencialDelMundo(a, 'JGarcia', null)).toBe(true);
		expect(usaCredencialDelMundo(a, 'jgarcia', 'otra')).toBe(false);
		expect(usaCredencialDelMundo(a, 'root', 'SolMar1234!')).toBe(false);
	});
});

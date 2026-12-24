// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La señal por otra trampa (§8.5, paso 13) en la entrega de eventos, contra una base de
 * datos de verdad (DATABASE_URL de .env; si no hay, se salta): un evento de la Cowrie con el
 * usuario sembrado, sin distinguir mayúsculas, deja su activación, sale crítico con dónde
 * estaba lo sembrado y comprueba la credencial; otros usuarios no la activan.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from './db/pruebas-auditoria';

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
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { GENESIS, hashEvento } = await import('@sugardaddy/contrato');
const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { recibirEventos } = hayBase ? await import('./sensor') : ({} as never);
const { activacionesDe } = hayBase ? await import('./sembradas') : ({} as never);
const { eq, inArray, like } = await import('drizzle-orm');

const P = 'zz-sembr';
const S = `${P}-s1`;
const COW = `${P}-cow`;
const CRED = `${P}-cred`;
const OTRA = `${P}-otra`;

async function limpiar() {
	await db.delete(s.activaciones).where(like(s.activaciones.trampa, `${P}%`));
	for (const t of [s.eventos, s.cuarentena, s.rupturas])
		await db.delete(t).where(like(t.sensor, `${P}%`));
	await db
		.update(s.trampas)
		.set({ senalTrampa: null })
		.where(like(s.trampas.id, `${P}%`));
	await db.delete(s.colocaciones).where(like(s.colocaciones.trampaNombre, `${P}%`));
	await db.delete(s.trampas).where(like(s.trampas.id, `${P}%`));
	await db.delete(s.destinos).where(like(s.destinos.id, `${P}%`));
	await db.delete(s.sensores).where(like(s.sensores.id, `${P}%`));
	await borrarAuditoriaDePrueba(db, like(s.auditoria.quien, `sensor ${P}%`));
}

const credencial = (id: string, usuario: string) => ({
	id,
	nombre: `${P} ${usuario}`,
	modulo: 'credencial-ssh',
	tipo: 'identidad' as const,
	sensor: S,
	destino: `${P}-fs01`,
	via: 'windows',
	ejecutor: 'manual@1',
	donde: 'pasos a mano',
	colocacion: 'colocada' as const,
	senalTrampa: COW,
	parametros: { objetivo: COW, usuario, sesion: 'nas42' },
	manual: { marca: { campo: 'origen.usuario', igual: usuario } } as never
});

let anterior = GENESIS;
let n = 0;
/* Una entrega de la Cowrie con un intento de entrada por cada usuario. */
async function entregar(usuarios: string[]) {
	const lineas = usuarios.map((usuario) => {
		n++;
		const l = JSON.stringify({
			version: 2,
			id: `5e3b0000-0000-4000-8c00-${String(n).padStart(12, '0')}`,
			cuando: new Date(Date.UTC(2026, 10, 27, 10, 0, n)).toISOString(),
			trampa: { id: COW, modulo: 'cowrie', tipo: 'contenedor' },
			sensor: S,
			origen: { ip: '203.0.113.77', usuario },
			accion: 'autenticacion',
			severidad: 'media',
			conexionEstablecida: true,
			hashAnterior: anterior
		});
		anterior = hashEvento(l);
		return l;
	});
	return recibirEventos(S, lineas);
}

describe.skipIf(!hayBase)('credenciales sembradas: la señal por su trampa objetivo', () => {
	beforeAll(async () => {
		await limpiar();
		await db
			.insert(s.sensores)
			.values({ id: S, nombre: S, claveHash: `x-${S}`, ultimoLatido: new Date() });
		await db.insert(s.destinos).values([
			{ id: S, nombre: S, tipo: 'maquina', sensor: S },
			{ id: `${P}-fs01`, nombre: 'fs01', tipo: 'maquina', descripcion: { so: 'windows' } }
		]);
		await db.insert(s.trampas).values([
			{
				id: COW,
				nombre: `${P} cowrie`,
				modulo: 'cowrie',
				tipo: 'contenedor',
				sensor: S,
				destino: S,
				donde: '0.0.0.0:2222',
				parametros: {},
				colocacion: 'comprobada',
				comprobada: new Date('2026-11-01T00:00:00Z')
			},
			credencial(CRED, 'svc_sql4k7'),
			credencial(OTRA, 'bkp_admin9q')
		]);
	});
	afterAll(async () => {
		if (!process.env.CONSERVAR) await limpiar();
	});

	it('otro usuario no la activa ni alerta', async () => {
		expect(await entregar(['root'])).toMatchObject({ aceptadas: 1 });
		const [e] = await db.select().from(s.eventos).where(eq(s.eventos.sensor, S));
		expect(e).toMatchObject({ alerta: null, severidad: 'media' });
		expect(await activacionesDe(CRED)).toEqual([]);
		const [c] = await db.select().from(s.trampas).where(eq(s.trampas.id, CRED));
		expect(c.comprobada).toBeNull();
	});

	it('el usuario sembrado, con otras mayúsculas: activación, crítica con dónde estaba y comprobada', async () => {
		expect(await entregar(['SVC_SQL4K7'])).toMatchObject({ aceptadas: 1 });
		const [e] = await db.select().from(s.eventos).where(eq(s.eventos.usuario, 'SVC_SQL4K7'));
		expect(e.severidad).toBe('critica');
		expect(e.alerta).toBe(`Seeded credential "${P} svc_sql4k7" (on fs01) was used`);
		const usos = await activacionesDe(CRED);
		expect(usos).toHaveLength(1);
		expect(usos[0]).toMatchObject({ evento: e.id, ip: '203.0.113.77', usuario: 'SVC_SQL4K7' });
		const [c] = await db.select().from(s.trampas).where(eq(s.trampas.id, CRED));
		expect(c.colocacion).toBe('comprobada');
		expect(c.comprobada?.getTime()).toBe(e.recibido.getTime());
		/* La otra credencial, con otro usuario, ni se entera. */
		expect(await activacionesDe(OTRA)).toEqual([]);
		const [o] = await db.select().from(s.trampas).where(eq(s.trampas.id, OTRA));
		expect(o.comprobada).toBeNull();
	});

	it('cada uso queda; la comprobación es la del primero', async () => {
		const [antes] = await db.select().from(s.trampas).where(eq(s.trampas.id, CRED));
		await entregar(['svc_sql4k7', 'svc_sql4k7']);
		expect(await activacionesDe(CRED)).toHaveLength(3);
		const [c] = await db.select().from(s.trampas).where(eq(s.trampas.id, CRED));
		expect(c.comprobada?.getTime()).toBe(antes.comprobada?.getTime());
		const todas = await db
			.select({ trampa: s.activaciones.trampa })
			.from(s.activaciones)
			.where(inArray(s.activaciones.trampa, [CRED, OTRA]));
		expect(todas.every((x) => x.trampa === CRED)).toBe(true);
	});
});

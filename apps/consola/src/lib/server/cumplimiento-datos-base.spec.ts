// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que la cobertura de cumplimiento lee de la base (DATABASE_URL de .env,
 * como las demás pruebas -base; si no hay, se salta): solo las trampas en
 * marcha, su entorno efectivo (el suyo o el de su sensor), las reglas activas
 * con respuesta automática que casan con cada una, las salidas de SIEM activas
 * y la evidencia del periodo sin pruebas ni eventos viejos.
 */
import { readFileSync } from 'node:fs';
import { like } from 'drizzle-orm';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

let hayBase = false;
try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
	hayBase = !!process.env.DATABASE_URL;
} catch {
	hayBase = !!process.env.DATABASE_URL;
}
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { datosCobertura, casaRegla, periodoDias } = hayBase
	? await import('./cumplimiento-datos')
	: ({} as never);
const { cobertura } = await import('./cumplimiento');

const P = 'zz-cump';
/* En Community no hay salidas ni motor de respuesta: la cobertura no los lee. */
const community = process.env.EDICION === 'community';
const DIA = 86_400_000;

async function limpiar() {
	await db.delete(s.eventos).where(like(s.eventos.sensor, `${P}%`));
	await db.delete(s.trampas).where(like(s.trampas.sensor, `${P}%`));
	await db.delete(s.destinos).where(like(s.destinos.id, `${P}%`));
	await db.delete(s.sensores).where(like(s.sensores.id, `${P}%`));
	await db.delete(s.reglas).where(like(s.reglas.id, `${P}%`));
	await db.delete(s.salidas).where(like(s.salidas.nombre, `${P}%`));
}

const evento = (trampa: string, sensor: string, n: number, cuando: Date, prueba = false) => ({
	id: crypto.randomUUID(),
	sensor,
	linea: '{}',
	hash: `${P}-${trampa}-${n}`,
	cuando,
	trampa,
	modulo: 'cowrie',
	tipo: 'ssh',
	accion: 'conexion',
	severidad: 'media' as const,
	conexionEstablecida: false,
	prueba
});

describe.skipIf(!hayBase)('casaRegla y el periodo', () => {
	it('una regla casa como en el motor: sus trampas y sus entornos, nulos = todas', () => {
		expect(casaRegla({ trampas: null, entornos: null }, 't', null)).toBe(true);
		expect(casaRegla({ trampas: ['t'], entornos: null }, 't', null)).toBe(true);
		expect(casaRegla({ trampas: ['u'], entornos: null }, 't', null)).toBe(false);
		expect(casaRegla({ trampas: null, entornos: ['dentro'] }, 't', 'dentro')).toBe(true);
		expect(casaRegla({ trampas: null, entornos: ['dentro'] }, 't', null)).toBe(false);
	});
	it('el periodo: 30, 90, 180 o 365 días; lo demás, 90', () => {
		expect(periodoDias('30')).toBe(30);
		expect(periodoDias('365')).toBe(365);
		expect(periodoDias('7')).toBe(90);
		expect(periodoDias(null)).toBe(90);
	});
});

describe.skipIf(!hayBase)('la cobertura con la base', () => {
	beforeAll(async () => {
		await limpiar();
		const ahora = new Date();
		const capacidades = {
			motor: {
				tipo: 'docker',
				version: '27.1.1',
				modo: 'rootful',
				so: 'linux',
				sistema: 'Ubuntu 24.04'
			},
			hechos: { 'red.direcciones': { valor: ['10.92.0.21'] } },
			cuando: ahora.toISOString()
		};
		await db.insert(s.sensores).values([
			{
				id: `${P}-dentro`,
				nombre: `${P}-dentro`,
				entorno: 'dentro',
				claveHash: `${P}-dentro`,
				remoto: true,
				ultimoLatido: ahora,
				capacidades
			},
			{
				id: `${P}-fuera`,
				nombre: `${P}-fuera`,
				entorno: 'perimetro-web',
				claveHash: `${P}-fuera`,
				remoto: true,
				ultimoLatido: ahora,
				capacidades
			}
		] as never);
		await db.insert(s.destinos).values([
			{ id: `${P}-m1`, nombre: `${P}-dentro`, tipo: 'maquina', sensor: `${P}-dentro` },
			{ id: `${P}-m2`, nombre: `${P}-fuera`, tipo: 'maquina', sensor: `${P}-fuera` }
		]);
		const comun = {
			modulo: 'cowrie',
			tipo: 'contenedor' as const,
			donde: '0.0.0.0:2222',
			parametros: { puertoSsh: 2222, telnet: 'no' },
			colocacion: 'comprobada' as const,
			comprobada: ahora
		};
		await db.insert(s.trampas).values([
			{ ...comun, id: `${P}-ssh`, nombre: `${P} ssh`, sensor: `${P}-dentro`, destino: `${P}-m1` },
			{ ...comun, id: `${P}-web`, nombre: `${P} web`, sensor: `${P}-fuera`, destino: `${P}-m2` },
			/* Afinada a mano: el sensor es External, la trampa dice Internal. */
			{
				...comun,
				id: `${P}-afinada`,
				nombre: `${P} afinada`,
				sensor: `${P}-fuera`,
				destino: `${P}-m2`,
				entorno: 'dentro'
			},
			/* Sin colocar: no está en marcha, no cuenta. */
			{
				...comun,
				id: `${P}-pendiente`,
				nombre: `${P} pendiente`,
				sensor: `${P}-dentro`,
				destino: `${P}-m1`,
				colocacion: 'por-colocar',
				comprobada: null
			}
		]);
		await db.insert(s.reglas).values([
			{
				id: `${P}-auto`,
				nombre: `${P} auto`,
				severidadMinima: 'baja',
				trampas: [`${P}-ssh`],
				respuestas: [{ modulo: 'bloquear-ip', modo: 'automatica' }]
			},
			/* Con aprobación no es automática. */
			{
				id: `${P}-aprobar`,
				nombre: `${P} aprobar`,
				severidadMinima: 'baja',
				trampas: [`${P}-web`],
				respuestas: [{ modulo: 'bloquear-ip', modo: 'aprobacion' }]
			},
			/* Desactivada: no cuenta. */
			{
				id: `${P}-apagada`,
				nombre: `${P} apagada`,
				severidadMinima: 'baja',
				trampas: [`${P}-web`],
				respuestas: [{ modulo: 'bloquear-ip', modo: 'automatica' }],
				activa: false
			}
		]);
		await db.insert(s.salidas).values([
			{ nombre: `${P} siem`, tipo: 'syslog', reglas: { severidadMinima: 'baja' } as never },
			{ nombre: `${P} teams`, tipo: 'teams', reglas: { severidadMinima: 'baja' } as never },
			{
				nombre: `${P} sentinel apagado`,
				tipo: 'sentinel',
				activa: false,
				reglas: { severidadMinima: 'baja' } as never
			}
		]);
		await db.insert(s.eventos).values([
			evento(`${P}-ssh`, `${P}-dentro`, 1, new Date(Date.now() - DIA)),
			evento(`${P}-ssh`, `${P}-dentro`, 2, new Date(Date.now() - 2 * DIA)),
			/* Una prueba («Probar») y uno de fuera del periodo: no cuentan. */
			evento(`${P}-ssh`, `${P}-dentro`, 3, new Date(Date.now() - DIA / 2), true),
			evento(`${P}-ssh`, `${P}-dentro`, 4, new Date(Date.now() - 40 * DIA))
		]);
	});
	afterAll(limpiar);

	it('solo las trampas en marcha, con su entorno efectivo, sus reglas y su evidencia', async () => {
		const d = await datosCobertura(30);
		const mias = d.trampas.filter((t) => t.id.startsWith(P));
		expect(mias.map((t) => t.id).sort()).toEqual([`${P}-afinada`, `${P}-ssh`, `${P}-web`]);
		const por = new Map(mias.map((t) => [t.id, t]));
		expect(por.get(`${P}-ssh`)).toMatchObject({
			externa: false,
			reglasAutomaticas: community ? [] : [`${P} auto`],
			eventos: 2,
			clase: 'servicio'
		});
		expect(por.get(`${P}-web`)).toMatchObject({ externa: true, reglasAutomaticas: [] });
		expect(por.get(`${P}-afinada`)?.externa).toBe(false);
		if (community) {
			expect(d.respuestas).toEqual([]);
			expect(d.siem).toEqual([]);
			return;
		}
		expect(d.respuestas.find((r) => r.modulo === 'bloquear-ip')?.reglas).toContain(`${P} auto`);
		expect(d.respuestas.find((r) => r.modulo === 'bloquear-ip')?.reglas).not.toContain(
			`${P} apagada`
		);
		const siem = d.siem.map((x) => x.nombre);
		expect(siem).toContain(`${P} siem`);
		expect(siem).not.toContain(`${P} teams`);
		expect(siem).not.toContain(`${P} sentinel apagado`);
	});

	it.skipIf(community)(
		'con eso, la cobertura resuelve las condiciones: SIEM sí, respuesta en la ssh, SENS en la web',
		async () => {
			const d = await datosCobertura(30);
			const marcos = cobertura({ ...d, trampas: d.trampas.filter((t) => t.id.startsWith(P)) });
			const filas = marcos.flatMap((m) => m.filas);
			const de = (clave: string, refuerzo: string | null) =>
				filas.find((f) => f.clave === clave)!.partes.find((p) => p.refuerzo === refuerzo)!;
			expect(de('ens:op.mon.3', 'R1').estado).toBe('apoyada');
			expect(de('ens:op.exp.7', 'R3').contribuyentes.map((c) => c.id)).toContain(`${P}-ssh`);
			expect(de('ens:op.exp.7', 'R3').contribuyentes.map((c) => c.id)).not.toContain(`${P}-web`);
			expect(de('ens:op.mon.3', 'R4').contribuyentes.map((c) => c.id)).toEqual([`${P}-web`]);
		}
	);

	it('la página carga lo mismo', async () => {
		const ruta = await import('../../routes/compliance/+page.server');
		const r = (await ruta.load({ url: new URL('http://x/compliance?days=30') } as never)) as {
			dias: number;
			marcos: unknown[];
			obligaciones: unknown[];
		};
		expect(r.dias).toBe(30);
		expect(r.marcos.length).toBe(7);
		expect(r.obligaciones.length).toBe(5);
	});
});

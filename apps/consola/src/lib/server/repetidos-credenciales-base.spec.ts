// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Repetidos con credenciales contra una base de datos de verdad (DATABASE_URL de .env;
 * si no hay, se salta). KEBAPS (0.33.3): tras la 0072 quedaban 34.478 repetidos de rdp
 * (el hash NTLMv2) y mysql como anomalía. El evento guardado tenía la credencial en
 * claro y la copia de la cuarentena, enmascarada: no eran «idénticos» aunque fuesen el
 * mismo evento leído otra vez.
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
vi.setConfig({ testTimeout: 30_000 });

const { hashEvento, GENESIS } = await import('@sugardaddy/contrato');
const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { recibirEventos, igualesSalvoCadena, MOTIVO_DUPLICADO, MOTIVO_REPETIDO } = hayBase
	? await import('./sensor')
	: ({} as never);
const { enmascararLinea } = await import('./credenciales-protegidas');
const { eq, inArray, sql } = await import('drizzle-orm');

const SENSOR = 'zz-prueba-rep-cred';
const RDP = 'zz-rdp1';
const MYSQL = 'zz-mysql1';
const NTLM =
	'administrator::WORKGROUP:1122334455667788:5f2d3c0a9b8e7d6c5b4a39281706f5e4:0101000000000000c0653150de09d201a1b2c3d4e5f60718';

let n = 0;
function evento(trampa: string, modulo: string, detalle: Record<string, unknown>, cambios = {}) {
	n++;
	return {
		version: 2,
		id: `7410de9f-fb8d-4132-949b-${String(n).padStart(12, '0')}`,
		cuando: new Date(Date.UTC(2026, 10, 20, 9, 0, n)).toISOString(),
		trampa: { id: trampa, modulo, tipo: 'contenedor' },
		sensor: SENSOR,
		origen: { ip: '198.51.100.9', usuario: 'administrator' },
		accion: 'autenticacion',
		severidad: 'alta',
		conexionEstablecida: true,
		detalle,
		crudo: '{"event":"auth"}',
		/* Donde fue la primera vez: la segunda llega en otro sitio de la cadena. */
		hashAnterior: 'c'.repeat(64),
		...cambios
	};
}
const rdp = (cambios = {}, hash = NTLM) =>
	evento(RDP, 'rdp', { tipo: 'rdp.auth', usuario_ntlm: 'administrator', ntlm_hash: hash }, cambios);
const mysql = (cambios = {}) =>
	evento(
		MYSQL,
		'mysql',
		{ usuario_mysql: 'root', password: 'Verano2026!', plugin: 'mysql_native_password' },
		cambios
	);

/* Como lo dejaba una consola de antes: la línea entera en claro en eventos. */
async function guardadoEnClaro(e: ReturnType<typeof evento>) {
	const linea = JSON.stringify(e);
	await db.insert(s.eventos).values({
		id: e.id,
		sensor: SENSOR,
		linea,
		hash: hashEvento(linea),
		cuando: new Date(e.cuando),
		trampa: e.trampa.id,
		modulo: e.trampa.modulo,
		tipo: e.trampa.tipo,
		accion: e.accion,
		severidad: 'alta',
		ip: e.origen.ip,
		usuario: e.origen.usuario,
		conexionEstablecida: true
	});
}

/* El mismo evento leído otra vez: otro sitio en la cadena. */
const otraVez = (e: object, anterior: string) => JSON.stringify({ ...e, hashAnterior: anterior });

async function limpiar() {
	for (const t of [s.eventos, s.cuarentena, s.rupturas])
		await db.delete(t).where(eq(t.sensor, SENSOR));
	await db.delete(s.trampas).where(inArray(s.trampas.id, [RDP, MYSQL]));
	await borrarAuditoriaDePrueba(db, eq(s.auditoria.quien, `sensor ${SENSOR}`));
	await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
}

const cuarentenaDe = async (linea: string) =>
	(
		await db
			.select()
			.from(s.cuarentena)
			.where(eq(s.cuarentena.hash, hashEvento(linea)))
	)[0];

describe.skipIf(!hayBase)('repetidos con credenciales', () => {
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.sensores).values({ id: SENSOR, nombre: SENSOR, claveHash: `x-${SENSOR}` });
		const comun = { tipo: 'contenedor' as const, donde: '-', parametros: {}, sensor: SENSOR };
		await db.insert(s.trampas).values({ id: RDP, nombre: 'rdp01', modulo: 'rdp', ...comun });
		await db.insert(s.trampas).values({ id: MYSQL, nombre: 'mysql01', modulo: 'mysql', ...comun });
	});
	afterAll(async () => {
		if (hayBase && !process.env.CONSERVAR) await limpiar();
	});

	let ultimo = GENESIS;
	async function recibir(...lineas: string[]) {
		const r = await recibirEventos(SENSOR, lineas);
		ultimo = r.ultimoHash;
		return r;
	}

	it('rdp: el mismo evento con el hash NTLMv2 en claro guardado y enmascarado en la cuarentena es un duplicado', async () => {
		const e = rdp();
		await guardadoEnClaro(e);
		const l = otraVez(e, ultimo);
		await recibir(l);
		const q = await cuarentenaDe(l);
		expect(q).toMatchObject({ duplicado: true, motivo: MOTIVO_DUPLICADO });
		/* La copia de la cuarentena sigue sin la credencial en claro (B-09). */
		expect(q.linea).not.toContain(NTLM);
	});

	it('mysql: lo mismo con la contraseña', async () => {
		const e = mysql();
		await guardadoEnClaro(e);
		const l = otraVez(e, ultimo);
		await recibir(l);
		expect(await cuarentenaDe(l)).toMatchObject({ duplicado: true, motivo: MOTIVO_DUPLICADO });
	});

	it('otra credencial (otra máscara) u otro campo cualquiera siguen contando', async () => {
		const e1 = rdp();
		await guardadoEnClaro(e1);
		/* Otro hash, con otro final: otra máscara. */
		const l1 = otraVez(
			{ ...e1, detalle: { ...e1.detalle, ntlm_hash: NTLM.slice(0, -2) + 'ff' } },
			ultimo
		);
		await recibir(l1);
		const e2 = mysql();
		await guardadoEnClaro(e2);
		const l2 = otraVez({ ...e2, detalle: { ...e2.detalle, usuario_mysql: 'admin' } }, ultimo);
		await recibir(l2);
		const e3 = rdp();
		await guardadoEnClaro(e3);
		const l3 = otraVez({ ...e3, origen: { ...e3.origen, ip: '198.51.100.10' } }, ultimo);
		await recibir(l3);
		for (const l of [l1, l2, l3])
			expect(await cuarentenaDe(l)).toMatchObject({ duplicado: false, motivo: MOTIVO_REPETIDO });
	});

	it('la regla: credenciales por su máscara, lo demás idéntico', () => {
		const e = rdp();
		const claro = JSON.stringify(e);
		const tapada = enmascararLinea(otraVez(e, 'f'.repeat(64)));
		expect(tapada).not.toContain(NTLM);
		expect(igualesSalvoCadena(claro, tapada)).toBe(true);
		expect(igualesSalvoCadena(tapada, claro)).toBe(true);
		expect(igualesSalvoCadena(claro, JSON.stringify({ ...e, accion: 'conexion' }))).toBe(false);
		/* Fuera del detalle no vale una máscara: el usuario del origen no es una credencial. */
		const usuario = JSON.stringify({ ...e, origen: { ...e.origen, usuario: 'a***********or' } });
		expect(igualesSalvoCadena(claro, usuario)).toBe(false);
		expect(igualesSalvoCadena(claro, '{roto')).toBe(false);
	});

	it('la migración 0077 pasa a duplicado lo de credenciales que la 0072 dejó, sin borrar nada', async () => {
		const filas: { linea: string; quiere: boolean }[] = [];
		for (const [e, quiere] of [
			[rdp(), true],
			[mysql(), true],
			/* Con un \u0000 (jsonb no lo admite) en las dos: igual que en la 0072, sin fallar. */
			[rdp({}, NTLM), true],
			[rdp(), false]
		] as const) {
			const guardado =
				filas.length === 2 ? { ...e, detalle: { ...e.detalle, comando: 'a\u0000b' } } : e;
			await guardadoEnClaro(guardado);
			const otra = quiere
				? guardado
				: { ...guardado, detalle: { ...guardado.detalle, ntlm_hash: NTLM.slice(0, -2) + 'ff' } };
			filas.push({ linea: enmascararLinea(otraVez(otra, 'a'.repeat(64))), quiere });
		}
		await db.insert(s.cuarentena).values(
			filas.map((f) => ({
				sensor: SENSOR,
				hash: hashEvento(f.linea),
				hashAnterior: 'a'.repeat(64),
				linea: f.linea,
				motivo: MOTIVO_REPETIDO
			}))
		);
		const total = (await db.select().from(s.cuarentena).where(eq(s.cuarentena.sensor, SENSOR)))
			.length;
		const migracion = readFileSync('drizzle/0077_repetidos_credenciales.sql', 'utf8').split(
			'--> statement-breakpoint'
		);
		await db.transaction(async (tx) => {
			for (const sentencia of migracion) await tx.execute(sql.raw(sentencia));
			const [profundo] = await tx.execute(sql`
				select pg_temp.sd_iguales(
					(repeat('[', 80) || '"abc"' || repeat(']', 80))::jsonb,
					(repeat('[', 80) || '"***"' || repeat(']', 80))::jsonb
				) as iguales
			`);
			expect(profundo.iguales).toBe(false);
		});
		for (const f of filas)
			expect(await cuarentenaDe(f.linea)).toMatchObject(
				f.quiere
					? { duplicado: true, motivo: MOTIVO_DUPLICADO }
					: { duplicado: false, motivo: MOTIVO_REPETIDO }
			);
		expect(
			(await db.select().from(s.cuarentena).where(eq(s.cuarentena.sensor, SENSOR))).length
		).toBe(total);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * scripts/clave.mjs contra una base de verdad (auditoría C10): recuperar una
 * cuenta desde la máquina hace lo mismo que restablecerla en la consola: cierra
 * sus sesiones y revoca sus tokens personales y las cuentas de servicio de las
 * que es propietario, con lo que tenían pendiente. DATABASE_URL (del entorno o
 * de .env); si no hay, se salta. Todo lleva el prefijo zz-clavemaq.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* Sin .env: vale el DATABASE_URL del entorno, si lo hay. */
}
const hayBase = !!process.env.DATABASE_URL;

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('../db') : ({} as never);
const { eq, like, or } = await import('drizzle-orm');

const P = 'zz-clavemaq';
const ID = `${P}-ana`;
const OID = `local:${ID}`;

async function limpiar() {
	await db.delete(s.peticionesApi).where(like(s.peticionesApi.tokenNombre, `${P}%`));
	await db.delete(s.tokensApi).where(like(s.tokensApi.nombre, `${P}%`));
	await db.delete(s.sesiones).where(like(s.sesiones.id, `${P}%`));
	await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.id, `${P}%`));
}

const clave = (...args: string[]) =>
	execFileSync(process.execPath, ['scripts/clave.mjs', ...args], {
		env: { ...process.env },
		encoding: 'utf8'
	});

async function sembrar() {
	await limpiar();
	await db.insert(s.usuariosLocales).values({
		id: ID,
		usuario: ID,
		nombre: 'Ana',
		correo: 'ana@zz-clavemaq.example',
		claveHash: 'x',
		roles: ['admin'],
		creadaPor: 'prueba'
	});
	await db
		.insert(s.sesiones)
		.values({ id: `${P}-sesion`, oid: OID, correo: 'a@x', nombre: 'Ana', roles: ['admin'] });
	const base = {
		creadorOid: OID,
		creadorNombre: 'Ana',
		creadorCorreo: 'a@x',
		prefijo: 'sdapi_x'
	};
	const [per] = await db
		.insert(s.tokensApi)
		.values({ ...base, nombre: `${P}-personal`, hash: `${P}-h1` })
		.returning();
	const [svc] = await db
		.insert(s.tokensApi)
		.values({
			...base,
			nombre: `${P}-servicio`,
			hash: `svc:${P}-h2`,
			tipo: 'servicio',
			caduca: new Date(Date.now() + 86_400_000)
		})
		.returning();
	await db.insert(s.peticionesApi).values({
		tokenId: per.id,
		tokenNombre: `${P}-personal`,
		creadorOid: OID,
		creadorNombre: 'Ana',
		creadorCorreo: 'a@x',
		caduca: new Date(Date.now() + 86_400_000),
		motivo: 'prueba',
		borrador: []
	});
	return [per.id, svc.id];
}

const vivos = async () =>
	(
		await db
			.select({ revocado: s.tokensApi.revocado })
			.from(s.tokensApi)
			.where(or(eq(s.tokensApi.creadorOid, OID), eq(s.tokensApi.propietarioOid, OID)))
	).filter((t) => !t.revocado).length;
const sesionAbierta = async () =>
	!(
		await db
			.select()
			.from(s.sesiones)
			.where(eq(s.sesiones.id, `${P}-sesion`))
	)[0].cerrada;

describe.skipIf(!hayBase)('clave.mjs: recuperar desde la máquina echa al de antes', () => {
	beforeAll(limpiar);
	afterAll(async () => {
		if (!process.env.CONSERVAR) await limpiar();
	});

	it('reset cierra la sesión y revoca el token personal y la cuenta de servicio', async () => {
		await sembrar();
		expect(await vivos()).toBe(2);
		expect(clave('reset', ID)).toContain('ACCESS RESTORED');
		expect(await sesionAbierta()).toBe(false);
		expect(await vivos()).toBe(0);
		const [pet] = await db
			.select({ estado: s.peticionesApi.estado })
			.from(s.peticionesApi)
			.where(like(s.peticionesApi.tokenNombre, `${P}%`));
		expect(pet.estado).toBe('rechazada');
	});

	it('separacion-apagar apaga la separación sin segundo administrador y lo audita', async () => {
		await db
			.insert(s.ajustes)
			.values({ clave: 'separacion-credenciales', valor: { activa: true, por: 'x', cuando: 'y' } })
			.onConflictDoUpdate({
				target: s.ajustes.clave,
				set: { valor: { activa: true, por: 'x', cuando: 'y' } }
			});
		try {
			expect(clave('separacion-apagar')).toContain('now off');
			const [f] = await db
				.select()
				.from(s.ajustes)
				.where(eq(s.ajustes.clave, 'separacion-credenciales'));
			expect((f.valor as { activa: boolean }).activa).toBe(false);
			expect(clave('separacion-apagar')).toContain('already off');
		} finally {
			await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'separacion-credenciales'));
		}
	});

	it('segundo-factor también', async () => {
		await sembrar();
		clave('segundo-factor', ID);
		expect(await sesionAbierta()).toBe(false);
		expect(await vivos()).toBe(0);
	});
});

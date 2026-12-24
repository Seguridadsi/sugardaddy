// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El código de emergencia contra una base de datos de verdad: el que crea el
 * instalador (scripts/codigo-emergencia.mjs) entra por la consola, vale una vez,
 * se cambia por otro y frena a quien prueba. DATABASE_URL (del entorno o de
 * .env); si no hay, se salta. El ajuste que hubiera se guarda y se repone.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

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

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const em = hayBase ? await import('./emergencia') : ({} as never);
const { eq } = await import('drizzle-orm');

const CLAVE = 'emergencia_codigo';
const script = (...args: string[]) =>
	execFileSync('node', ['scripts/codigo-emergencia.mjs', ...args], {
		env: process.env,
		encoding: 'utf8'
	}).trim();

describe.skipIf(!hayBase)('código de emergencia', () => {
	let previo: unknown;

	beforeAll(async () => {
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
		previo = f?.valor;
	});

	afterAll(async () => {
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
		if (previo) await db.insert(s.ajustes).values({ clave: CLAVE, valor: previo });
	});

	beforeEach(async () => {
		em._olvidarFallos();
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	});

	it('el formato: seis grupos de cuatro, sin letras que se confunden', () => {
		for (let i = 0; i < 50; i++) {
			const c = em.generarCodigoEmergencia();
			expect(c).toMatch(/^[A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){5}$/);
		}
	});

	it('el del instalador entra, se gasta y deja otro que también entra', async () => {
		const c = script('--si-no-hay');
		expect(c).toMatch(/^[A-Z2-9]{4}(-[A-Z2-9]{4}){5}$/);
		expect(await em.estadoCodigoEmergencia()).toMatchObject({ por: 'installer' });

		/* Escrito a mano: minúsculas, espacios en vez de guiones. */
		const r = await em.canjearCodigoEmergencia(c.toLowerCase().replaceAll('-', ' '), '10.0.0.1');
		expect(r.ok).toBe(true);
		if (!r.ok) return;
		expect(r.nuevo).not.toBe(c);

		expect((await em.canjearCodigoEmergencia(c, '10.0.0.1')).ok).toBe(false);
		expect((await em.canjearCodigoEmergencia(r.nuevo, '10.0.0.1')).ok).toBe(true);
	});

	it('--si-no-hay no toca el que ya hay; sin él, lo cambia', async () => {
		const c = script();
		expect(script('--si-no-hay')).toBe('');
		const otro = script();
		expect(otro).not.toBe(c);
		expect((await em.canjearCodigoEmergencia(c, '10.0.0.2')).ok).toBe(false);
		expect((await em.canjearCodigoEmergencia(otro, '10.0.0.2')).ok).toBe(true);
	});

	it('el de Ajustes sustituye al anterior', async () => {
		const viejo = await em.nuevoCodigoEmergencia('ana@cliente.es');
		const nuevo = await em.nuevoCodigoEmergencia('ana@cliente.es');
		expect(await em.estadoCodigoEmergencia()).toMatchObject({ por: 'ana@cliente.es' });
		expect((await em.canjearCodigoEmergencia(viejo, '10.0.0.3')).ok).toBe(false);
		expect((await em.canjearCodigoEmergencia(nuevo, '10.0.0.3')).ok).toBe(true);
	});

	it('sustituirlo cierra las sesiones abiertas con el anterior, salvo la de quien lo hace', async () => {
		const sesion = (id: string) =>
			db.insert(s.sesiones).values({
				id,
				oid: 'emergencia:codigo',
				correo: 'emergency',
				nombre: 'Emergency',
				roles: ['admin'],
				soporte: false
			});
		const t = Date.now();
		await sesion(`zz-em-otra-${t}`);
		await sesion(`zz-em-mia-${t}`);
		await em.nuevoCodigoEmergencia('ana@cliente.es', `zz-em-mia-${t}`);
		const cerrada = async (id: string) =>
			(await db.select().from(s.sesiones).where(eq(s.sesiones.id, id)))[0].cerrada;
		expect(await cerrada(`zz-em-otra-${t}`)).not.toBeNull();
		expect(await cerrada(`zz-em-mia-${t}`)).toBeNull();
		await db.delete(s.sesiones).where(eq(s.sesiones.oid, 'emergencia:codigo'));
	});

	it('sin código en el nodo no entra nada', async () => {
		const r = await em.canjearCodigoEmergencia(em.generarCodigoEmergencia(), '10.0.0.4');
		expect(r).toEqual({ ok: false, motivo: 'invalido' });
	});

	it('dos a la vez con el mismo código: entra solo uno', async () => {
		const c = await em.nuevoCodigoEmergencia('ana@cliente.es');
		const r = await Promise.all([
			em.canjearCodigoEmergencia(c, '10.0.0.5'),
			em.canjearCodigoEmergencia(c, '10.0.0.6')
		]);
		expect(r.filter((x) => x.ok)).toHaveLength(1);
	});

	it('cinco fallos desde una IP la frenan, aunque luego acierte; otra IP sigue', async () => {
		const c = await em.nuevoCodigoEmergencia('ana@cliente.es');
		const t = Date.now();
		for (let i = 0; i < 5; i++)
			expect((await em.canjearCodigoEmergencia('AAAA-BBBB', '10.0.0.7', t)).ok).toBe(false);
		expect(await em.canjearCodigoEmergencia(c, '10.0.0.7', t)).toEqual({
			ok: false,
			motivo: 'frenado'
		});
		/* Pasado el cuarto de hora, vuelve a poder. */
		expect((await em.canjearCodigoEmergencia(c, '10.0.0.7', t + 16 * 60_000)).ok).toBe(true);
	});

	it('cambiar de dirección dentro del mismo /64 de IPv6 no da intentos nuevos', async () => {
		const c = await em.nuevoCodigoEmergencia('ana@cliente.es');
		const t = Date.now();
		for (let i = 0; i < 5; i++)
			await em.canjearCodigoEmergencia('AAAA-BBBB', `2001:db8:77:1::${i + 1}`, t);
		expect(await em.canjearCodigoEmergencia(c, '2001:db8:77:1:9:9:9:9', t)).toEqual({
			ok: false,
			motivo: 'frenado'
		});
		/* Otro /64 distinto no queda frenado por eso. */
		expect((await em.canjearCodigoEmergencia(c, '2001:db8:77:2::1', t)).ok).toBe(true);
	});

	it('lo caducado se tira sin recorrer lo vivo, y de una red solo cuentan los fallos de su ventana', async () => {
		em._olvidarFallos();
		const c = await em.nuevoCodigoEmergencia('ana@cliente.es');
		const t = Date.now();
		for (let i = 0; i < 30; i++)
			await em.canjearCodigoEmergencia('AAAA-BBBB', `2001:db8:a${i.toString(16)}::1`, t);
		expect(em._tamanoFallos()).toBe(30);
		/* Cuatro fallos viejos y uno reciente de otra red: el cuarto de hora ya pasó para los viejos. */
		for (let i = 0; i < 4; i++) await em.canjearCodigoEmergencia('AAAA-BBBB', '10.0.0.40', t);
		const luego = t + 16 * 60_000;
		await em.canjearCodigoEmergencia('AAAA-BBBB', '10.0.0.41', luego);
		expect(em._tamanoFallos()).toBe(1);
		/* Cuatro viejos más uno nuevo no suman cinco. */
		for (let i = 0; i < 4; i++)
			await em.canjearCodigoEmergencia('AAAA-BBBB', '10.0.0.42', luego - 60_000);
		await em.canjearCodigoEmergencia('AAAA-BBBB', '10.0.0.42', luego + 14 * 60_000);
		expect(
			(await em.canjearCodigoEmergencia(c, '10.0.0.42', luego + 14 * 60_000 + 1)).motivo
		).not.toBe('frenado');
	});

	it('el registro de fallos tiene tope aunque cada intento venga de una red distinta', async () => {
		em._topeFallos(40);
		try {
			const t = Date.now();
			for (let i = 0; i < 100; i++)
				await em.canjearCodigoEmergencia('AAAA-BBBB', `2001:db8:${i.toString(16)}::1`, t);
			expect(em._tamanoFallos()).toBeLessThanOrEqual(40);
		} finally {
			em._topeFallos(10_000);
		}
	});
});

describe.skipIf(!hayBase)('código de alta de llave (scripts/emergencia.mjs)', () => {
	const ALTA = 'emergencia_alta';
	const poner = (codigo: string, caduca: Date) => {
		const valor = {
			hash: createHash('sha256').update(codigo).digest('hex'),
			caduca: caduca.toISOString()
		};
		return db
			.insert(s.ajustes)
			.values({ clave: ALTA, valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	};
	let previo: unknown;

	beforeAll(async () => {
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, ALTA));
		previo = f?.valor;
	});

	afterAll(async () => {
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, ALTA));
		if (previo) await db.insert(s.ajustes).values({ clave: ALTA, valor: previo });
	});

	it('vale para una sola llave aunque se registren dos a la vez', async () => {
		await poner('uno-solo', new Date(Date.now() + 60_000));
		const r = await Promise.all(Array.from({ length: 5 }, () => em._gastarCodigoAlta('uno-solo')));
		expect(r.filter(Boolean)).toHaveLength(1);
		expect(await em.codigoValido('uno-solo')).toBe(false);
	});

	it('no se gasta si es otro código o ya caducó', async () => {
		await poner('bueno', new Date(Date.now() + 60_000));
		expect(await em._gastarCodigoAlta('otro')).toBe(false);
		expect(await em.codigoValido('bueno')).toBe(true);
		await poner('viejo', new Date(Date.now() - 1000));
		expect(await em._gastarCodigoAlta('viejo')).toBe(false);
	});
});

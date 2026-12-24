// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El uso de la API en la auditoría, agregado (uso-api.ts), contra Postgres de verdad
 * (se salta sin DATABASE_URL): una fila por token, minuto, vía, ruta y estado con su
 * cuenta; la query no cuenta como ruta distinta; y el tope global de filas por volcado.
 */
import { readFileSync } from 'node:fs';
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from '../db/pruebas-auditoria';

try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* sin .env: hayBase será false y el bloque se salta */
}
const hayBase = !!process.env.DATABASE_URL;
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('../db') : ({} as never);
const U = hayBase ? await import('./uso-api') : ({} as never);
const { like, eq } = await import('drizzle-orm');

const P = 'zz-usoapi';
const ctx = (n: number) =>
	({ tokenId: `${P}-t${n}`, quien: `${P}-quien${n}` }) as unknown as Parameters<
		typeof U.anotarUso
	>[0];
const T0 = Date.UTC(2026, 11, 20, 12, 0, 30);

async function limpiar() {
	await borrarAuditoriaDePrueba(db, like(s.auditoria.quien, `${P}%`));
	await borrarAuditoriaDePrueba(db, eq(s.auditoria.accion, 'API token usage log capped'));
}

describe.skipIf(!hayBase)('uso de la API agregado, contra la base', () => {
	afterEach(async () => {
		U.olvidarUso();
		await limpiar();
	});
	afterAll(limpiar);

	it('mil lecturas en un minuto son una fila con n=1000, sin la query', async () => {
		for (let i = 0; i < 1000; i++)
			U.anotarUso(
				ctx(1),
				{ via: 'api', recurso: `GET /api/v1/alerts?page=${i}`, estado: 200, ip: '198.51.100.9' },
				T0 + (i % 20) * 1000
			);
		/* El minuto aún no se cerró: nada escrito. */
		expect(await U.volcarUso(T0 + 25_000)).toBe(0);
		expect(await U.volcarUso(T0 + 60_000)).toBe(1);
		const filas = await db
			.select()
			.from(s.auditoria)
			.where(eq(s.auditoria.quien, `${P}-quien1`));
		expect(filas).toHaveLength(1);
		expect(filas[0]).toMatchObject({
			accion: 'API request',
			detalle: { token: `${P}-t1`, via: 'api', recurso: 'GET /api/v1/alerts', estado: 200, n: 1000 }
		});
	});

	it('otro estado u otra ruta es otra fila', async () => {
		const d = { via: 'api' as const, ip: null };
		U.anotarUso(ctx(2), { ...d, recurso: 'GET /a', estado: 200 }, T0);
		U.anotarUso(ctx(2), { ...d, recurso: 'GET /a', estado: 429 }, T0);
		U.anotarUso(ctx(2), { ...d, recurso: 'GET /b', estado: 200 }, T0);
		expect(await U.volcarUso(T0, true)).toBe(3);
	});

	it('el tope global: más de MAX_FILAS_VOLCADO claves se suman en una y avisa una vez', async () => {
		const total = U.MAX_FILAS_VOLCADO + 10;
		for (let i = 0; i < total; i++)
			U.anotarUso(ctx(3), { via: 'api', recurso: `GET /r${i}`, estado: 200, ip: null }, T0);
		const n = await U.volcarUso(T0, true);
		/* Las del tope, la suma del resto y el aviso. */
		expect(n).toBe(U.MAX_FILAS_VOLCADO + 2);
		const propias = await db
			.select()
			.from(s.auditoria)
			.where(eq(s.auditoria.quien, `${P}-quien3`));
		expect(propias).toHaveLength(U.MAX_FILAS_VOLCADO);
		const [aviso] = await db
			.select()
			.from(s.auditoria)
			.where(eq(s.auditoria.accion, 'API token usage log capped'));
		expect(aviso.detalle).toMatchObject({ agrupadas: 10, limite: U.MAX_FILAS_VOLCADO });
		/* Un segundo desborde dentro de la hora: la suma sí, el aviso no. */
		for (let i = 0; i < total; i++)
			U.anotarUso(ctx(3), { via: 'api', recurso: `GET /r${i}`, estado: 200, ip: null }, T0 + 5000);
		expect(await U.volcarUso(T0 + 5000, true)).toBe(U.MAX_FILAS_VOLCADO + 1);
	});
});

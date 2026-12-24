// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Audit logs: la consulta dice si hay más entradas que las que enseña (se lee una fila de más, sin
 * contar la tabla), con y sin búsqueda. Contra una base de verdad (DATABASE_URL del entorno o de
 * .env; si no hay, se salta). Quien zz-audtope-<hora>.
 */
import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it, vi } from 'vitest';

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
const { auditoria, auditoriaPagina, FILAS_AUDITORIA } = hayBase
	? await import('./gestion')
	: ({} as never);

/* La auditoría solo crece (un disparador impide borrar): quien único por pasada, sin limpiar. */
const QUIEN = `zz-audtope-${Date.now()}`;

describe.skipIf(!hayBase)('Audit logs: aviso de que hay más entradas que las mostradas', () => {
	beforeAll(async () => {
		await db
			.insert(s.auditoria)
			.values(
				Array.from({ length: 7 }, (_, n) => ({ quien: QUIEN, accion: `zz tope ${n}`, detalle: {} }))
			);
	});
	it('con más filas que el tope devuelve solo el tope, las más recientes, y hayMas', async () => {
		const p = await auditoriaPagina(QUIEN, 5);
		expect(p.filas).toHaveLength(5);
		expect(p.hayMas).toBe(true);
		expect(p.filas.map((f: { accion: string }) => f.accion)).toEqual([
			'zz tope 6',
			'zz tope 5',
			'zz tope 4',
			'zz tope 3',
			'zz tope 2'
		]);
	});

	it('justo en el tope, o por debajo, no hay aviso', async () => {
		expect((await auditoriaPagina(QUIEN, 7)).hayMas).toBe(false);
		expect((await auditoriaPagina(QUIEN, 7)).filas).toHaveLength(7);
		expect(await auditoriaPagina(QUIEN, 8)).toMatchObject({ hayMas: false });
	});

	it('la búsqueda cuenta solo lo que casa, y auditoria() sigue dando la lista sola', async () => {
		expect(await auditoriaPagina('zz tope 6', 5)).toMatchObject({ hayMas: false });
		expect(await auditoria(QUIEN, 3)).toHaveLength(3);
		expect(FILAS_AUDITORIA).toBe(300);
	});
});

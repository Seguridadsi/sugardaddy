// SPDX-License-Identifier: AGPL-3.0-only
import { sql } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { db } from './db';
import { LINEA_SIN_NULOS, lineaJson } from './linea-json';

/* Una línea con \u0000, como la que tiró /attack en KEBAPS el 2026-12-12. */
const CON_NULO = String.raw`{"detalle":{"eventid":"x.login","usuario":"ad\u0000min","texto":"a\\u0000b"}}`;

describe('la línea de un evento se lee como jsonb aunque traiga \\u0000', () => {
	it('sin el arreglo, Postgres la rechaza', async () => {
		const e = await db.execute(sql`select (${CON_NULO}::text)::jsonb`).catch((x: unknown) => x);
		expect(String((e as { cause?: unknown }).cause ?? e)).toMatch(/Unicode escape/);
	});

	it('con lineaJson y LINEA_SIN_NULOS se lee, con U+FFFD en su sitio', async () => {
		const [r] = (await db.execute(
			sql`select ${lineaJson(sql`${CON_NULO}::text`)} #>> '{detalle,usuario}' as u,
				${lineaJson(sql`${CON_NULO}::text`)} #>> '{detalle,texto}' as t,
				${sql.raw(LINEA_SIN_NULOS(`'${CON_NULO.replace(/'/g, "''")}'::text`))} #>> '{detalle,eventid}' as e`
		)) as unknown as { u: string; t: string; e: string }[];
		expect(r.u).toBe('ad�min');
		/* El «\u0000» escrito tal cual sigue siendo texto. */
		expect(r.t).toBe('a\\uFFFDb');
		expect(r.e).toBe('x.login');
	});
});

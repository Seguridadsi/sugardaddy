// SPDX-License-Identifier: AGPL-3.0-only
import { json } from '@sveltejs/kit';
import { sql } from 'drizzle-orm';
import { db } from '#lib/server/db/index.ts';

/* Para el actualizador: tras cambiar de imagen, la consola tiene que responder y llegar a su base de datos. */
export const GET = async () => {
	await db.execute(sql`select 1`);
	return json({ ok: true });
};

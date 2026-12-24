// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Cuándo caduca el token del registro de imágenes de este nodo: lo dice el panel en el estado
 * firmado (registroCaduca) y aquí se guarda. Aparte de caducidades.ts para que canal.ts lo
 * guarde sin arrastrar registro.ts (que importa canal.ts).
 */
import { eq } from 'drizzle-orm';
import { db, schema as s } from './db';

export const AJUSTE_REGISTRO_CADUCA = 'registro-caduca';

const fecha = (v: unknown): Date | null => {
	if (typeof v !== 'string' || !v.trim()) return null;
	const d = new Date(v);
	return Number.isNaN(d.getTime()) ? null : d;
};

/* Lo que manda el panel: una fecha, null (no la sabe) o nada (un panel anterior: no se toca). */
export async function guardarCaducidadRegistro(v: string | null | undefined) {
	if (v === undefined) return;
	const valor = { caduca: fecha(v)?.toISOString() ?? null };
	await db
		.insert(s.ajustes)
		.values({ clave: AJUSTE_REGISTRO_CADUCA, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

export async function caducidadRegistro(): Promise<Date | null> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, AJUSTE_REGISTRO_CADUCA));
	return fecha((f?.valor as { caduca?: unknown } | undefined)?.caduca);
}

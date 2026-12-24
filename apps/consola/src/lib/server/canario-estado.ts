// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que se lee del canario (canario.ts): la última comprobación de punta a punta
 * de cada trampa, para la pestaña «Health», y sus avisos de salud. Aparte del
 * canario, que sale de «Prueba mi detección» (no va en Community y arrastra
 * medio servidor): aquí solo se lee su tabla.
 */
import { eq, inArray } from 'drizzle-orm';
import { db, schema as s } from './db';

/* Avisa desde estos fallos seguidos: uno solo puede ser un sensor que se reiniciaba. */
export const FALLOS_CANARIO = 2;

type Fila = typeof s.canario.$inferSelect;

/* La última comprobación de cada trampa, para la pestaña «Health». */
export async function estadoCanario() {
	return db
		.select({
			trampa: s.canario.trampa,
			nombre: s.trampas.nombre,
			sensor: s.trampas.sensor,
			cuando: s.canario.cuando,
			clave: s.canario.clave,
			texto: s.canario.texto,
			fallos: s.canario.fallos,
			ultimoOk: s.canario.ultimoOk,
			segundos: s.canario.segundos
		})
		.from(s.canario)
		.innerJoin(s.trampas, eq(s.trampas.id, s.canario.trampa))
		.orderBy(s.trampas.nombre);
}

export type ProblemaCanario = {
	clave: string;
	codigo: 'salud.trampa-no-detecta';
	sobre: { tipo: 'trampa'; id: string; nombre: string };
	severidad: 'alta';
	titulo: string;
	texto: string;
};

/* Los avisos del canario, puros: las trampas con FALLOS_CANARIO o más seguidos. */
export function problemasDeCanario(
	filas: Pick<Fila, 'trampa' | 'fallos' | 'texto' | 'ultimoOk'>[],
	nombres: Map<string, string>
): ProblemaCanario[] {
	const r: ProblemaCanario[] = [];
	for (const f of filas) {
		const nombre = nombres.get(f.trampa);
		if (f.fallos < FALLOS_CANARIO || !nombre) continue;
		const desde = f.ultimoOk
			? ` The last check that got through was on ${f.ultimoOk.toISOString().slice(0, 16).replace('T', ' ')} UTC.`
			: '';
		r.push({
			clave: `canario:${f.trampa}`,
			codigo: 'salud.trampa-no-detecta',
			sobre: { tipo: 'trampa', id: f.trampa, nombre },
			severidad: 'alta',
			titulo: `Honeypot "${nombre}" is not detecting`,
			texto: `The console has probed it ${f.fallos} times in a row and its event did not arrive. ${f.texto}${desde}`
		});
	}
	return r;
}

/* Los avisos del canario de ahora (salidas/salud.ts). */
export async function problemasCanarioDeAhora(): Promise<ProblemaCanario[]> {
	const filas = await db.select().from(s.canario);
	const malas = filas.filter((f) => f.fallos >= FALLOS_CANARIO);
	if (!malas.length) return [];
	const nombres = new Map(
		(
			await db
				.select({ id: s.trampas.id, nombre: s.trampas.nombre })
				.from(s.trampas)
				.where(
					inArray(
						s.trampas.id,
						malas.map((f) => f.trampa)
					)
				)
		).map((t) => [t.id, t.nombre])
	);
	return problemasDeCanario(malas, nombres);
}

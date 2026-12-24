// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Cuando cambian las reglas de quienEs, lo ya guardado se vuelve a mirar solo. El atacante
 * se guarda al recibir (eventos.atacante_clase y eventos.atacante), así que un agente que
 * las firmas de entonces no conocían se quedaba para siempre como «Browser» o «curl»:
 * pasó con ARTEX en api-docker (2026-12).
 *
 * Repasa los eventos de los últimos DIAS_RECLASIFICAR días, del más antiguo al más nuevo,
 * por lotes y con pausa para no quitarle la base a nadie. Guarda por dónde va en `ajustes`:
 * un reinicio sigue donde estaba, y con las mismas reglas no se repite.
 *
 * Solo escribe si ahora se reconoce un agente de IA que no estaba (o con otro nombre);
 * nunca quita ni rebaja lo que ya había. La línea firmada no se toca. Al mapa público no se
 * vuelve a subir nada: allí cada evento cuenta en la hora en que llega al panel, y lo
 * atrasado saldría como si hubiera pasado hoy.
 */
import { eq, sql } from 'drizzle-orm';
import { columnasAtacante } from '#lib/atacante.ts';
import { DIAS_AGENTES } from './agentes-vistos';
import { db, schema as s } from './db';

/*
 * Se sube al cambiar las reglas (quien-es*.ts y las firmas). reglas-quien.spec.ts falla si
 * cambian sin subirlo: guarda la huella de esos ficheros.
 */
export const REGLAS_QUIEN = 4;

export const DIAS_RECLASIFICAR = DIAS_AGENTES;
export const CADA_RECLASIFICAR_MS = 6 * 60 * 60_000;
const CLAVE = 'reclasificar-quien';
const LOTE = 500;
const PAUSA_MS = 500;

type Cursor = { recibido: string; id: string };
type Estado = { reglas: number; cursor: Cursor | null; hecho: boolean };
export type ResultadoReclasificar = { leidos: number; cambiados: Record<string, number> };

async function leerEstado(): Promise<Estado | null> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	return (f?.valor as Estado | undefined) ?? null;
}

async function guardarEstado(valor: Estado) {
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

function detalleDe(linea: string): Record<string, unknown> | null {
	try {
		const d = (JSON.parse(linea) as { detalle?: unknown })?.detalle;
		return d && typeof d === 'object' && !Array.isArray(d) ? (d as Record<string, unknown>) : null;
	} catch {
		return null;
	}
}

let enCurso = false;

export async function reclasificarQuien(
	o: { ahora?: number; reglas?: number; lote?: number; pausaMs?: number } = {}
): Promise<ResultadoReclasificar | null> {
	const reglas = o.reglas ?? REGLAS_QUIEN;
	const lote = o.lote ?? LOTE;
	const pausa = o.pausaMs ?? PAUSA_MS;
	if (enCurso) return null;
	const antes = await leerEstado();
	if (antes?.reglas === reglas && antes.hecho) return null;
	enCurso = true;
	try {
		const r: ResultadoReclasificar = { leidos: 0, cambiados: {} };
		const inicio = new Date((o.ahora ?? Date.now()) - DIAS_RECLASIFICAR * 86_400_000);
		let cursor: Cursor = (antes?.reglas === reglas && antes.cursor) || {
			recibido: inicio.toISOString(),
			id: '00000000-0000-0000-0000-000000000000'
		};
		for (;;) {
			const filas = await db
				.select({
					id: s.eventos.id,
					linea: s.eventos.linea,
					clase: s.eventos.atacanteClase,
					nombre: s.eventos.atacante,
					recibido: sql<string>`${s.eventos.recibido}::text`
				})
				.from(s.eventos)
				.where(
					sql`(${s.eventos.recibido}, ${s.eventos.id}) > (${cursor.recibido}::timestamptz, ${cursor.id}::uuid)`
				)
				.orderBy(s.eventos.recibido, s.eventos.id)
				.limit(lote);
			const cambios: { id: string; nombre: string }[] = [];
			for (const f of filas) {
				const a = columnasAtacante(detalleDe(f.linea));
				if (a.atacanteClase !== 'ia' || !a.atacante) continue;
				if (f.clase === 'ia' && f.nombre === a.atacante) continue;
				cambios.push({ id: f.id, nombre: a.atacante });
				r.cambiados[a.atacante] = (r.cambiados[a.atacante] ?? 0) + 1;
			}
			if (cambios.length)
				await db.transaction(async (tx) => {
					for (const c of cambios)
						await tx
							.update(s.eventos)
							.set({ atacanteClase: 'ia', atacante: c.nombre })
							.where(eq(s.eventos.id, c.id));
				});
			r.leidos += filas.length;
			const ultima = filas.at(-1);
			if (ultima) cursor = { recibido: ultima.recibido, id: ultima.id };
			const hecho = filas.length < lote;
			await guardarEstado({ reglas, cursor: hecho ? null : cursor, hecho });
			if (hecho) return r;
			if (pausa) await new Promise((ok) => setTimeout(ok, pausa));
		}
	} finally {
		enCurso = false;
	}
}

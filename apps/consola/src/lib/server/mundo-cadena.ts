// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La cadena del mundo común (dejar actuar, idea 4; mundo.ts): reconocer al
 * recibir un evento que el atacante entró, o lo intentó, en una trampa con el
 * acceso que las DEMÁS trampas del sensor dejan ver (un .env, un script, un
 * historial), y contar en qué paso va: cuántas trampas distintas lleva abiertas
 * así esa dirección.
 *
 * Solo cuenta si alguna trampa del sensor reparte el mundo (pide ${sd.mundo}):
 * si no, ese acceso no está a la vista en ningún sitio. Y hace falta la clave,
 * salvo con el usuario cebo de una base (que ya es señal por sí solo): un
 * usuario de servicio como «webapp» lo prueba cualquiera.
 */
import { and, eq, like, ne, sql } from 'drizzle-orm';
import { honeycosas } from './catalogo';
import { db, schema as s } from './db';
import { semillaDelNodo } from './identidad';
import { credencialDe, usaCredencialDelMundo, type Acceso } from './mundo';

type Bd = Pick<typeof db, 'select'>;

export const PREFIJO_ALERTA = 'Chain step ';

export async function prepararCadena(sensor: string) {
	const filas = await db
		.select({ id: s.trampas.id, modulo: s.trampas.modulo, parametros: s.trampas.parametros })
		.from(s.trampas)
		.where(eq(s.trampas.sensor, sensor));
	const catalogo = new Map(honeycosas().map((h) => [h.id, h]));
	const repartido = filas.some((f) =>
		JSON.stringify(catalogo.get(f.modulo) ?? {}).includes('${sd.mundo}')
	);
	if (!repartido) return async () => null;
	/* La misma que reparte el plan (sensor.ts): la de la instalación. */
	const sem = await semillaDelNodo();
	const accesos = new Map<string, { acceso: Acceso; cebo: boolean }>();
	for (const f of filas) {
		const parametros = (f.parametros ?? {}) as Record<string, unknown>;
		const acceso = credencialDe({ id: f.id, modulo: f.modulo, parametros, semilla: sem });
		accesos.set(f.id, { acceso, cebo: parametros.usuarioCebo === acceso.usuario });
	}
	/*
	 * El paso de la cadena si el evento usa el acceso del mundo de su trampa, o null.
	 * bd: la transacción en curso (ve los eventos de la misma entrega).
	 */
	return async (
		bd: Bd,
		e: { trampa: string; ip: string | null; usuario: string | null; contrasena: string | null }
	): Promise<number | null> => {
		const a = accesos.get(e.trampa);
		if (!a) return null;
		if (!e.contrasena && !a.cebo) return null;
		if (!usaCredencialDelMundo(a.acceso, e.usuario, e.contrasena)) return null;
		if (!e.ip) return 1;
		const [r] = await bd
			.select({ n: sql<number>`count(distinct ${s.eventos.trampa})::int` })
			.from(s.eventos)
			.where(
				and(
					eq(s.eventos.ip, e.ip),
					like(s.eventos.alerta, `${PREFIJO_ALERTA}%`),
					ne(s.eventos.trampa, e.trampa)
				)
			);
		return (r?.n ?? 0) + 1;
	};
}

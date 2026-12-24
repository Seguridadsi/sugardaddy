// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las claves de ${sd.accesos} de un sensor (accesos-cebo.ts): las de las trampas
 * del nodo que reparten accesos cebo, primero las de ese sensor (sus migas solo
 * nombran a las suyas) y luego las demás (portal de agentes y ficheros cebo, que
 * pueden estar en cualquier sitio), las activas antes que las quitadas.
 */
import { desc } from 'drizzle-orm';
import { honeycosas } from './catalogo';
import { db, schema as s } from './db';
import { marcaDeTrampa } from './marca-secretos-nodo';
import { esEmisorDeAccesos, textoAccesos } from './accesos-cebo';

export async function accesosDelNodo(sensor: string): Promise<string> {
	const emisores = new Set(
		honeycosas()
			.filter(esEmisorDeAccesos)
			.map((h) => h.id)
	);
	const filas = await db
		.select({
			id: s.trampas.id,
			modulo: s.trampas.modulo,
			sensor: s.trampas.sensor,
			activo: s.trampas.activo
		})
		.from(s.trampas)
		.orderBy(desc(s.trampas.activo), s.trampas.id);
	const de = filas.filter((f) => emisores.has(f.modulo));
	const orden = [
		...de.filter((f) => f.sensor === sensor && f.activo),
		...de.filter((f) => f.sensor !== sensor && f.activo),
		...de.filter((f) => !f.activo)
	];
	return textoAccesos(orden.map((f) => marcaDeTrampa(f.id)));
}

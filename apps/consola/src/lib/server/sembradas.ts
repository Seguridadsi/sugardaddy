/*
 * Lo sembrado que avisa por otra trampa (docs/diseno/modulo-despliegue.md §8.5, paso 13):
 * una credencial puesta a mano (credencial-ssh, -rdp, -smb…) no tiene señal propia; avisa
 * cuando alguien la usa contra su trampa objetivo (la Cowrie a la que apunta). El evento de
 * esa trampa que cumple su marca (el usuario sembrado, sin distinguir mayúsculas) la activa:
 * queda en `activaciones`, el evento sale crítico con dónde estaba lo sembrado y la
 * credencial queda comprobada. Lo hace la entrega de eventos (sensor.ts, guardarEntrega).
 *
 * Es de la edición Community: las credenciales sembradas a mano son libres.
 */
import { and, desc, eq, isNotNull } from 'drizzle-orm';
import type { Marca } from '@sugardaddy/contrato';
import { db, schema as s } from './db';
import type { Bd } from './destinos';

export type Sembrada = { id: string; nombre: string; destino: string | null; marca: Marca };

/*
 * Por cada trampa objetivo, las credenciales que apuntan a ella con su marca ya rellena
 * (la de sus pasos generados). Una consulta por entrega. Las que no tienen marca (una
 * consola anterior, o pasos sin generar) no se activan: no hay con qué reconocerlas.
 */
export async function sembradasPorObjetivo(bd: Bd = db): Promise<Map<string, Sembrada[]>> {
	const filas = await bd
		.select({
			id: s.trampas.id,
			nombre: s.trampas.nombre,
			objetivo: s.trampas.senalTrampa,
			manual: s.trampas.manual,
			destino: s.destinos.nombre
		})
		.from(s.trampas)
		.leftJoin(s.destinos, eq(s.destinos.id, s.trampas.destino))
		.where(isNotNull(s.trampas.senalTrampa));
	const r = new Map<string, Sembrada[]>();
	for (const f of filas) {
		const marca = f.manual?.marca;
		if (!f.objetivo || !marca) continue;
		const lista = r.get(f.objetivo) ?? [];
		lista.push({ id: f.id, nombre: f.nombre, destino: f.destino, marca });
		r.set(f.objetivo, lista);
	}
	return r;
}

/* La alerta del evento: qué credencial y dónde estaba sembrada. */
export const alertaSembrada = (x: Pick<Sembrada, 'nombre' | 'destino'>) =>
	`Seeded credential "${x.nombre}"${x.destino ? ` (on ${x.destino})` : ''} was used`;

/* Las últimas activaciones de una credencial sembrada, para su ficha. */
export async function activacionesDe(trampa: string, limite = 20, bd: Bd = db) {
	const filas = await bd
		.select({
			evento: s.activaciones.evento,
			recibido: s.activaciones.recibido,
			ip: s.eventos.ip,
			usuario: s.eventos.usuario,
			trampa: s.eventos.trampa
		})
		.from(s.activaciones)
		.innerJoin(s.eventos, eq(s.eventos.id, s.activaciones.evento))
		.where(and(eq(s.activaciones.trampa, trampa)))
		.orderBy(desc(s.activaciones.recibido))
		.limit(limite);
	return filas.map((f) => ({ ...f, recibido: f.recibido.toISOString() }));
}

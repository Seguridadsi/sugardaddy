// SPDX-License-Identifier: AGPL-3.0-only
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
import { and, desc, eq, inArray, isNotNull } from 'drizzle-orm';
import type { Marca } from '@sugardaddy/contrato';
import { ENTRADAS_KEEPASS } from './balizas';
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
	await sembradasDeBaliza(bd, r);
	return r;
}

/*
 * Los cebos de baliza que también dejan credenciales (no tienen trampa objetivo propia):
 * usar contra una trampa de red lo que dejan se atribuye al cebo.
 *  - keepass-cebo (H91): el usuario de cada entrada de su base, contra la trampa de su módulo.
 *  - sysvol-cebo (H90): el usuario del Groups.xml (parámetro `usuario`), contra cualquier trampa
 *    de red: quien lo descifra lo prueba donde le abran una puerta (RDP, SMB, SSH…).
 * Solo los cebos dados de alta: uno retirado no se atribuye nada.
 */
async function sembradasDeBaliza(bd: Bd, r: Map<string, Sembrada[]>) {
	const cebos = await bd
		.select({
			id: s.trampas.id,
			nombre: s.trampas.nombre,
			modulo: s.trampas.modulo,
			parametros: s.trampas.parametros,
			destino: s.destinos.nombre
		})
		.from(s.trampas)
		.leftJoin(s.destinos, eq(s.destinos.id, s.trampas.destino))
		.where(
			and(eq(s.trampas.activo, true), inArray(s.trampas.modulo, ['keepass-cebo', 'sysvol-cebo']))
		);
	if (!cebos.length) return;
	const red = await bd
		.select({ id: s.trampas.id, modulo: s.trampas.modulo })
		.from(s.trampas)
		.where(and(eq(s.trampas.activo, true), eq(s.trampas.tipo, 'contenedor')));
	const anadir = (objetivo: string, x: Sembrada) => {
		const lista = r.get(objetivo) ?? [];
		lista.push(x);
		r.set(objetivo, lista);
	};
	for (const c of cebos) {
		const base = { id: c.id, nombre: c.nombre, destino: c.destino };
		if (c.modulo === 'keepass-cebo') {
			for (const e of ENTRADAS_KEEPASS)
				for (const o of red.filter((x) => x.modulo === e.modulo))
					anadir(o.id, { ...base, marca: { campo: 'origen.usuario', igual: e.usuario } });
			continue;
		}
		const usuario = c.parametros?.usuario;
		if (typeof usuario !== 'string' || !usuario) continue;
		for (const o of red)
			anadir(o.id, { ...base, marca: { campo: 'origen.usuario', igual: usuario } });
	}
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

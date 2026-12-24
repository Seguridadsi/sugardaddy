// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las trampas de contenedor activas de todo el nodo como migas (migas.ts) y
 * el contexto que de ellas sacan los ficheros cebo (contexto-cebo.ts). Es la
 * misma cuenta que hace sensor.ts para el plan de un sensor (migaDeTrampa), pero
 * sobre todos los sensores: un fichero cebo se deja en un equipo real, que no
 * tiene por qué ser el de ningún sensor. Con un solo sensor, el mundo es el
 * mismo que ven sus trampas (mismos nombres de equipo).
 *
 * Solo se mira si la trampa existe y se puede desplegar (módulo conocido,
 * vía de contenedor, parámetros válidos): la licencia y la autorización las
 * resuelve el plan, y una trampa parada en espera sigue siendo un equipo
 * creíble de la empresa.
 */
import { and, eq } from 'drizzle-orm';
import {
	hechosDeSensor,
	proyectarParaSensor,
	validarParametros,
	viaDe
} from '@sugardaddy/contrato';
import { honeycosas } from './catalogo';
import { schema as s } from './db';
import type { Bd } from './destinos';
import { ipDeLaMaquina } from './hechos';
import { identidad, semillaDelNodo } from './identidad';
import { claveNodo } from './marca-secretos-nodo';
import { contextoDeCebo, type ContextoCebo } from './contexto-cebo';
import { migaDeTrampa, type Miga } from './migas';

export async function migasDelNodo(bd: Bd): Promise<{
	migas: (Miga & { id: string })[];
	trampas: Map<string, { modulo: string; parametros: Record<string, unknown> }>;
	sensores: Set<string>;
}> {
	const catalogo = new Map(honeycosas().map((h) => [h.id, h]));
	const filas = await bd
		.select({
			id: s.trampas.id,
			modulo: s.trampas.modulo,
			via: s.trampas.via,
			parametros: s.trampas.parametros,
			escucha: s.trampas.escucha,
			sensor: s.trampas.sensor,
			capacidades: s.sensores.capacidades,
			red: s.sensores.red
		})
		.from(s.trampas)
		.leftJoin(s.sensores, eq(s.sensores.id, s.trampas.sensor))
		.where(and(eq(s.trampas.activo, true), eq(s.trampas.ejecutor, 'contenedor@1')));
	const migas: (Miga & { id: string })[] = [];
	const trampas = new Map<string, { modulo: string; parametros: Record<string, unknown> }>();
	const sensores = new Set<string>();
	for (const f of filas.sort((a, b) => a.id.localeCompare(b.id))) {
		const h = catalogo.get(f.modulo);
		const via = h && viaDe(h, f.via);
		if (!h || !via || via.ejecutor !== 'contenedor@1') continue;
		const p = validarParametros(h.parametros, f.parametros);
		if (!p.ok) continue;
		const m = proyectarParaSensor(h, via.id);
		const ipMaquina = ipDeLaMaquina(
			hechosDeSensor(f.capacidades ?? undefined)['red.direcciones']?.valor,
			f.red ?? null
		);
		const miga = migaDeTrampa({
			id: f.id,
			modulo: h.id,
			escucha: f.escucha,
			ipMaquina,
			red: m.red,
			puertos: m.contenedor?.puertos,
			parametros: p.valor
		});
		if (!miga) continue;
		migas.push(miga);
		trampas.set(f.id, { modulo: f.modulo, parametros: p.valor });
		if (f.sensor) sensores.add(f.sensor);
	}
	return { migas, trampas, sensores };
}

/*
 * El contexto de un fichero cebo (marca, acceso, migas y mundo) para su trampa
 * y su destino, con la clave del nodo y la identidad del cliente.
 */
export async function contextoCeboDelNodo(
	bd: Bd,
	trampa: string,
	destino: string
): Promise<ContextoCebo> {
	const { migas, trampas } = await migasDelNodo(bd);
	const { dominio } = await identidad();
	const semilla = await semillaDelNodo();
	return contextoDeCebo({
		trampa,
		destino,
		claveNodo: claveNodo(),
		dominio,
		/* La de la instalación, la misma que usa el plan (al azar y guardada). */
		semilla,
		migas,
		trampas
	});
}

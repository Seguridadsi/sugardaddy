// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Un nodo de Community registrado comparte con SeguridadSI las IP de los agentes de IA de
 * ataque que detectan sus trampas (Kino, 2026-11-29), para la inteligencia de amenazas:
 * llegan a las listas abiertas de agentes de IA (agentes-ia.txt/.csv). Sin Canal: va con el
 * token del registro (indicadoresPorRegistro, /api/registro/indicadores).
 *
 * Sale lo mismo que sube un nodo de Cloud (indicadoresPendientes: IP públicas con conexión
 * completa, sin pruebas, balizas, pentest, orígenes conocidos ni falsos positivos, y sin la
 * lista blanca), pero solo las IP en las que se reconoció un agente del vocabulario cerrado,
 * y de cada una solo la IP, el agente, el tipo de trampa y la hora. Nunca eventos,
 * contraseñas, comandos ni el nombre de la trampa.
 *
 * Encendido de serie al registrarse; se apaga en Ajustes → Free registration. Lleva su
 * propia marca, así que no se manda dos veces; lo que llega con el ajuste apagado no sale
 * nunca (al encenderlo, la marca se pone en ese momento). Si el panel frena (429), se
 * espera lo que diga; sin red, se reintenta en la siguiente vuelta, sin perder nada.
 */
import { eq } from 'drizzle-orm';
import { agentesValidos, type IndicadorSubida } from '@sugardaddy/canal';
import { auditar } from './consultas';
import { db, schema as s } from './db';
import { indicadoresPendientes, marcarSubidos } from './inteligencia';
import { indicadoresPorRegistro, puedeRegistrarse, tieneRegistro } from './registro';

const AJUSTE = 'registro-compartir';
const MARCA = 'indicadores-community';
const LOTE = 500;
export const CADA_COMPARTIR_MS = 60 * 60_000;

type Ajuste = { activo: boolean };

/* En memoria: tras un reinicio, como mucho otro 429. */
let esperarHasta = 0;

export async function compartirAgentes(): Promise<Ajuste> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, AJUSTE));
	return { activo: (f?.valor as Ajuste | undefined)?.activo !== false };
}

export async function guardarCompartirAgentes(quien: string, activo: boolean) {
	const valor: Ajuste = { activo };
	await db
		.insert(s.ajustes)
		.values({ clave: AJUSTE, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	/* Lo que llegó con el ajuste apagado no sale al encenderlo: se empieza desde ahora. */
	if (activo) await marcarSubidos(new Date().toISOString(), MARCA);
	await auditar(quien, activo ? 'AI agent sharing enabled' : 'AI agent sharing disabled');
}

/* Solo lo que tiene agente, y de cada una solo la IP, el agente, el tipo de trampa y la hora. */
export function recortar(lista: IndicadorSubida[]): IndicadorSubida[] {
	return lista.flatMap((i) => {
		const agentes = agentesValidos(i.agentes);
		if (!agentes.length) return [];
		return [
			{
				valor: i.valor,
				clase: 'ip' as const,
				tipo: i.tipo,
				...(i.modulos?.length ? { modulos: i.modulos } : {}),
				primeraVez: i.primeraVez,
				eventos: 1,
				conexion: 'tcp' as const,
				agentes
			}
		];
	});
}

export async function compartirAgentesIa(ahora = Date.now()) {
	if (ahora < esperarHasta) return 'esperando' as const;
	if (!(await puedeRegistrarse()) || !(await tieneRegistro())) return 'no-toca' as const;
	if (!(await compartirAgentes()).activo) return 'apagado' as const;
	const { indicadores, hasta } = await indicadoresPendientes(MARCA);
	const lista = recortar(indicadores);
	for (let i = 0; i < lista.length; i += LOTE) {
		const r = await indicadoresPorRegistro(lista.slice(i, i + LOTE));
		if (!r) return 'no-toca' as const;
		if (!r.ok) {
			if (r.reintentar) esperarHasta = ahora + r.reintentar * 1000;
			return 'fallo' as const;
		}
	}
	await marcarSubidos(hasta, MARCA);
	return 'compartido' as const;
}

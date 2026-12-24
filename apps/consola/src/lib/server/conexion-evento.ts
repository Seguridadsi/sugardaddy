// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Si un evento trae una conexión de verdad desde su IP. Vive aparte de
 * incidentes-puntos.ts porque también lo usa consultas.ts, que viaja a Community,
 * y Community no lleva los incidentes.
 */
import type { Evento } from '@sugardaddy/contrato';

/*
 * ¿Vino una conexión de la IP de este evento? No si el evento lo dice, ni si la IP salió
 * del cuerpo de un POST: entonces la conexión es otra (ipSocket). Lo primero lo dice el
 * manifiesto de la trampa, y receptor-balizas no distingue el GET del POST.
 */
export function conConexion(
	e: Pick<Evento, 'conexionEstablecida' | 'origen'> & {
		detalle?: Record<string, unknown>;
		trampa?: Pick<Evento['trampa'], 'modulo'>;
	}
): boolean {
	/* La nube que empuja un webhook sin IP en el cuerpo no es quien ataca (iocs.ts). */
	const origen = e.detalle?.origen;
	if ((origen === 'aws' || origen === 'azure') && typeof e.detalle?.ipSocket !== 'string')
		return false;
	/* Los vigía de Windows mandan la IP del evento desde la tarea del servidor vigilado: el
	 * socket es el del servidor y la IP es la del atacante. El relé nunca emite este origen. */
	if (e.detalle?.origen === 'windows') return e.conexionEstablecida;
	const socket = e.detalle?.ipSocket;
	return e.conexionEstablecida && !(typeof socket === 'string' && socket !== e.origen.ip);
}

/*
 * ¿La sesión la dice solo la trampa? El sensor pone detalle.sesion = «dicha» cuando la
 * trampa escribe que hubo sesión TCP completa y la máquina no la vio (o no pudo mirarlo):
 * una trampa tomada puede escribir la IP que quiera (ZS-7, índice 5 de la auditoría de
 * código del 2026-11-27). Ese evento ya llega con conexionEstablecida falso; la IP se
 * puede contener, pero solo con aprobación (iocs.ts, motor.ts).
 */
export const sesionDicha = (e: { detalle?: Record<string, unknown> }) =>
	e.detalle?.sesion === 'dicha';

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El contenedor sugardaddy-exo (respuesta «bloquear-dominio») no va en el compose
 * del nodo: lo arranca el actualizador (sensor/internal/actualizador/exo.go) solo
 * mientras haga falta, porque pesa cientos de MB (PowerShell). Hace falta si el
 * conector está guardado, activo o no, o si alguien lo ha probado hace poco: la
 * prueba de conexión del alta va antes de guardar y necesita el contenedor.
 */
import { eq } from 'drizzle-orm';
import { db, schema as s } from './db';
import { hayQueTenerExo } from './exo-nodo-base';

export { hayQueTenerExo, VIDA_PEDIDO_MS } from './exo-nodo-base';

export const MODULO_EXO = 'bloquear-dominio';
const CLAVE_PEDIDO = 'exo-pedido';
/* Apunta que alguien necesita el contenedor ahora (prueba de conexión). */
export async function pedirExo(ahora = new Date()): Promise<void> {
	const valor = { cuando: ahora.toISOString() };
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE_PEDIDO, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

/* Lo que contesta GET /api/actualizador/exo. */
export async function exoNecesario(ahora = Date.now()): Promise<{ necesario: boolean }> {
	const [conector] = await db
		.select({ modulo: s.respuestasConfig.modulo })
		.from(s.respuestasConfig)
		.where(eq(s.respuestasConfig.modulo, MODULO_EXO));
	const [pedido] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE_PEDIDO));
	const cuando = (pedido?.valor as { cuando?: unknown } | undefined)?.cuando;
	return {
		necesario: hayQueTenerExo(!!conector, typeof cuando === 'string' ? cuando : null, ahora)
	};
}

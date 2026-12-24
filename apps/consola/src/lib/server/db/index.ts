// SPDX-License-Identifier: AGPL-3.0-only
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';
import { building } from '$app/env';
import { env } from '#lib/server/entorno.ts';
import * as schema from './schema';

/* Al compilar se cargan los módulos pero no se consulta nada; postgres solo conecta en la primera consulta. */
if (!env.DATABASE_URL && !building)
	throw new Error('Falta DATABASE_URL: copia .env.example a .env');

/*
 * La base de datos vive en el mismo nodo que la consola, así que la conexión
 * no sale de la máquina y no lleva TLS.
 */
/* Los NOTICE de Postgres no van al registro: el disparador de incidentes suelta
   uno («sd_quitados already exists») por cada tanda de eventos y lo llenaba. */
const onnotice = () => {};
export const db = drizzle(postgres(env.DATABASE_URL ?? '', { max: 10, onnotice }), { schema });

/*
 * Las salidas (avisos y SIEM, lib/server/salidas) van por sus propias dos
 * conexiones: por mucho que tengan que encolar o enviar, nunca dejan sin
 * conexión a la recepción de eventos ni a las páginas.
 */
export const dbSalidas = drizzle(postgres(env.DATABASE_URL ?? '', { max: 2, onnotice }), {
	schema
});
export { schema };

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Carga los datos de ejemplo en una base de datos vacía.
 *
 * Los eventos se encadenan de verdad, sensor a sensor, como lo haría el sensor
 * real: así la verificación de la cadena se puede probar desde el primer día.
 * Cada sensor recibe un token nuevo; se guardan en .sensores.dev.json (fuera
 * del repositorio) para arrancar sensores de prueba.
 *
 * Uso:  npm run db:semilla            (no toca una base de datos con datos)
 *       npm run db:semilla -- --reiniciar
 *
 * --reiniciar vacía los datos de ejemplo, pero NO la auditoría: solo crece (un disparador en la
 * base impide borrarla ni truncarla), y la carga deja su propia línea al final.
 */

import { createHash, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/postgres-js';
import postgres from 'postgres';
import { GENESIS, hashEvento } from '@sugardaddy/contrato';
import * as s from '../src/lib/server/db/schema.ts';
import * as ejemplo from './datos-ejemplo.ts';
import { completarDestinos } from './destinos.mjs';

const conexion = postgres(process.env.DATABASE_URL ?? '');
const db = drizzle(conexion);

const [{ n }] = await db.select({ n: sql<number>`count(*)::int` }).from(s.sensores);
if (n > 0 && !process.argv.includes('--reiniciar')) {
	console.log('The database already has data. Use --reiniciar to start from scratch.');
	await conexion.end();
	process.exit(0);
}

await db.execute(
	sql`truncate ajustes, listas, aprobaciones, reglas, respuestas_config, eventos, trampas, destinos, sensores restart identity cascade`
);

const tokens: Record<string, string> = {};
await db.insert(s.sensores).values(
	ejemplo.sensores.map((x) => {
		const token = randomBytes(32).toString('base64url');
		tokens[x.id] = token;
		return {
			id: x.id,
			nombre: x.nombre,
			red: x.red,
			vlan: x.vlan,
			claveHash: createHash('sha256').update(token).digest('hex'),
			ultimoLatido: new Date(x.ultimoLatido),
			entorno: x.entorno ?? null
		};
	})
);

await db.insert(s.trampas).values(ejemplo.trampas.map((x) => ({ ...x, parametros: {} })));

/* Del más antiguo al más reciente, encadenando por sensor. */
const ultimo: Record<string, string> = {};
const filas = [...ejemplo.eventos].reverse().map((e) => {
	const linea = JSON.stringify({ ...e, hashAnterior: ultimo[e.sensor] ?? GENESIS });
	const hash = hashEvento(linea);
	ultimo[e.sensor] = hash;
	return {
		id: e.id,
		sensor: e.sensor,
		linea,
		hash,
		cuando: new Date(e.cuando),
		trampa: e.trampa.id,
		modulo: e.trampa.modulo,
		tipo: e.trampa.tipo,
		accion: e.accion,
		severidad: e.severidad,
		ip: e.origen.ip ?? null,
		usuario: e.origen.usuario ?? null,
		conexionEstablecida: e.conexionEstablecida
	};
});
await db.insert(s.eventos).values(filas);
/* Como al arrancar: cada sensor con su destino, y cada trampa con el suyo y su colocación. */
await completarDestinos(conexion);
for (const [sensor, hash] of Object.entries(ultimo))
	await db
		.update(s.sensores)
		.set({ ultimoHash: hash })
		.where(sql`id = ${sensor}`);

await db.insert(s.reglas).values(
	ejemplo.reglas.map((r) => ({
		id: r.id,
		nombre: r.nombre,
		severidadMinima: r.severidadMinima,
		trampas: r.trampas === 'todos' ? null : r.trampas,
		entornos: r.entornos ?? null,
		respuestas: r.respuestas,
		activa: r.activa
	}))
);

/*
 * Los módulos de respuesta que usan esas reglas, activados: sin esto el motor no
 * ofrecería ninguno (activa=false por defecto) y /responses saldría todo
 * inactivo. Es un ejemplo en local: no llevan credenciales, así que la contención
 * real fallaría cerrada; en simulación o a la espera de aprobación, que es lo que
 * enseña la demo, no hace falta. Se deriva de las propias reglas para no
 * desincronizarse.
 */
const modulosDeReglas = [
	...new Set(ejemplo.reglas.flatMap((r) => r.respuestas.map((x) => x.modulo)))
];
if (modulosDeReglas.length)
	await db
		.insert(s.respuestasConfig)
		.values(modulosDeReglas.map((modulo) => ({ modulo, activa: true })));

await db.insert(s.aprobaciones).values(
	ejemplo.aprobaciones.map((a) => ({
		regla: a.regla,
		respuesta: a.respuesta,
		objetivo: a.objetivo,
		evento: a.evento,
		creado: new Date(a.cuando)
	}))
);

await db
	.insert(s.listas)
	.values(ejemplo.listas.map((l) => ({ ...l, caduca: l.caduca ? new Date(l.caduca) : null })));

await db.insert(s.ajustes).values([
	{ clave: 'comparticion', valor: { compartir: true, recibir: true } },
	{ clave: 'nodo', valor: ejemplo.cliente }
]);
await db.insert(s.auditoria).values({ quien: 'semilla', accion: 'datos de ejemplo cargados' });

writeFileSync('.sensores.dev.json', JSON.stringify(tokens, null, '\t') + '\n', { mode: 0o600 });
console.log(
	`Loaded ${ejemplo.sensores.length} sensors, ${filas.length} events and ${ejemplo.listas.length} list entries.`
);
console.log('Sensor tokens in .sensores.dev.json');
await conexion.end();

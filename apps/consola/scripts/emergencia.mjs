// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Código de un solo uso para registrar una llave de emergencia cuando ya
 * nadie puede entrar en la consola. Solo lo puede sacar quien tiene acceso a
 * la máquina del nodo:
 *
 *   sudo docker compose --env-file .env --env-file versiones.env exec consola node scripts/emergencia.mjs
 *
 * Vale 30 minutos y para una sola llave.
 */
import { createHash, randomBytes } from 'node:crypto';
import postgres from 'postgres';

const sql = postgres(process.env.DATABASE_URL ?? '', { max: 1, onnotice: () => {} });
const codigo = randomBytes(24).toString('base64url');
const valor = {
	hash: createHash('sha256').update(codigo).digest('hex'),
	caduca: new Date(Date.now() + 30 * 60_000).toISOString()
};
await sql`insert into ajustes (clave, valor) values ('emergencia_alta', ${JSON.stringify(valor)}::text::jsonb)
	on conflict (clave) do update set valor = excluded.valor`;
await sql`insert into auditoria (quien, accion) values ('node machine', 'emergency enrollment code generated')`;
await sql.end();
const base = process.env.ORIGIN ?? 'https://<consola>';
console.log(
	`Open in a browser within 30 minutes:\n\n  ${base}/emergency/enroll?codigo=${codigo}\n`
);

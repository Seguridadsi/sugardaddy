// SPDX-License-Identifier: AGPL-3.0-only
/* Los agentes de IA aprobados del cliente (lib/agentes-aprobados.ts), en ajustes. */
import { eq } from 'drizzle-orm';
import { leerAgentesAprobados } from '#lib/agentes-aprobados.ts';
import { db, schema as s } from './db';

const AJUSTE = 'agentes-aprobados';

export async function agentesAprobados(): Promise<string[]> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, AJUSTE));
	const v = f?.valor;
	return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

export async function guardarAgentesAprobados(quien: string, texto: string) {
	const r = leerAgentesAprobados(texto);
	if (!r.ok) return r;
	await db
		.insert(s.ajustes)
		.values({ clave: AJUSTE, valor: r.lista })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor: r.lista } });
	await db
		.insert(s.auditoria)
		.values({ quien, accion: 'approved AI agents changed', detalle: { agentes: r.lista } });
	return r;
}

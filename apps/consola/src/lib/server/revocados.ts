// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La lista de revocación de este nodo (docs/diseno/revocacion.md): las huellas que retiran las
 * versiones firmadas que tiene (la que le dio el panel, la completa y la que instaló el
 * actualizador), comprobadas con sus claves. Se juntan: una revocación es el lado seguro, y la
 * siguiente versión que se instale las sustituye. La miran las trampas de partner
 * (catalogo-partner.ts) y la licencia de un MSP o del registro (candado.ts).
 */
import { eq } from 'drizzle-orm';
import { leerRevocados, verificarRelease, type ReleaseFirmada } from '@sugardaddy/canal';
import { confianza } from './claves';
import { db, schema as s } from './db';

export async function revocadosVigentes(): Promise<string[]> {
	const clave = confianza();
	if (!clave) return [];
	const [r] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'release'));
	const [a] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'actualizacion'));
	const rv = r?.valor as { firmada?: ReleaseFirmada; completa?: ReleaseFirmada } | undefined;
	const av = a?.valor as { release?: ReleaseFirmada | null } | undefined;
	const todas = new Set<string>();
	for (const f of [rv?.firmada, rv?.completa, av?.release]) {
		if (!f?.release || !f.firma) continue;
		const v = verificarRelease(clave, f);
		if (v.ok) for (const h of leerRevocados(v.release)) todas.add(h);
	}
	return [...todas];
}

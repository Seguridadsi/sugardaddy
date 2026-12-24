// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Revocar los tokens de API de una persona (local:<id>, Entra u OIDC): la usan
 * auth/local.ts (restablecer, quitar admin, retirar), la recuperación por correo
 * y la baja en la revisión de accesos (revision-accesos.ts; auditoría C09).
 * Vive aparte para que la importen los dos sin un ciclo. scripts/clave.mjs
 * repite la misma condición en SQL (no puede importar TypeScript).
 */
import { and, inArray, isNull, eq, sql } from 'drizzle-orm';
import { db, schema as s } from '../db';
import { auditar } from '../consultas';

/*
 * Revoca DE VERDAD los tokens de API activos de una persona, por su oid (no solo que
 * dejen de valer mientras siga así): si mañana vuelve a ser administrador o
 * recupera su contraseña, sus tokens de antes no resucitan. La tabla viaja con
 * el esquema compartido; en Community no tiene filas y esto no hace nada.
 *
 * Y las cuentas de servicio de las que es PROPIETARIO (lib/server/api/tokens.ts):
 * las que creó, salvo que otro administrador las haya rotado desde entonces
 * (rotar es hacerse cargo: pasan a depender de ese). Así una cuenta de servicio
 * no sirve para que quien ya no debe entrar se quede dentro por la API.
 */
const deLaPersona = (oid: string) =>
	and(
		isNull(s.tokensApi.revocado),
		sql`(case when ${s.tokensApi.tipo} = 'servicio' then coalesce(${s.tokensApi.propietarioOid}, ${s.tokensApi.creadorOid}) else ${s.tokensApi.creadorOid} end) = ${oid}`
	);

/* Lo que revocaría revocarTokensApiDeOid, sin tocarlo: para avisar antes de desactivar la cuenta. */
export async function tokensVivosDeOid(oid: string) {
	return db
		.select({ id: s.tokensApi.id, nombre: s.tokensApi.nombre, tipo: s.tokensApi.tipo })
		.from(s.tokensApi)
		.where(deLaPersona(oid));
}

export async function revocarTokensApiDeOid(quien: string, oid: string, motivo: string) {
	const revocados = await db
		.update(s.tokensApi)
		.set({ revocado: new Date(), revocadoPor: quien, anteriorHash: null, anteriorHasta: null })
		.where(deLaPersona(oid))
		.returning({ id: s.tokensApi.id, nombre: s.tokensApi.nombre, tipo: s.tokensApi.tipo });
	for (const t of revocados)
		await auditar(
			quien,
			t.tipo === 'servicio' ? 'API service account revoked' : 'API token revoked',
			{ id: t.id, nombre: t.nombre, motivo }
		);
	/*
	 * Las fuentes de IOC que dio de alta: como una cuenta de
	 * servicio, dependen de quien las creó y caen con su cuenta.
	 */
	const fuentes = await db
		.update(s.fuentesIoc)
		.set({ estado: 'revocada', revocado: new Date(), revocadoPor: quien })
		.where(and(isNull(s.fuentesIoc.revocado), eq(s.fuentesIoc.creadorOid, oid)))
		.returning({ id: s.fuentesIoc.id, nombre: s.fuentesIoc.nombre });
	for (const f of fuentes)
		await auditar(quien, 'API service account for IOC source revoked', {
			id: f.id,
			nombre: f.nombre,
			motivo
		});
	/*
	 * Y lo que esos tokens tenían pendiente de aprobar (MCP guiado) se rechaza,
	 * cada petición con su línea. Es la consulta de rechazarPeticionesDe
	 * (lib/server/api/tokens.ts), repetida aquí: importarla haría un ciclo
	 * (tokens.ts importa auth/local.ts, que importa esto).
	 */
	if (revocados.length) {
		const rechazadas = await db
			.update(s.peticionesApi)
			.set({ estado: 'rechazada', decidida: new Date(), decididaPor: quien })
			.where(
				and(
					inArray(
						s.peticionesApi.tokenId,
						revocados.map((t) => t.id)
					),
					eq(s.peticionesApi.estado, 'pendiente')
				)
			)
			.returning({ id: s.peticionesApi.id, tokenId: s.peticionesApi.tokenId });
		for (const p of rechazadas)
			await auditar(quien, 'API deployment request rejected', {
				peticion: p.id,
				token: p.tokenId,
				motivo: `token revoked: ${motivo}`
			});
	}
	return revocados.length;
}

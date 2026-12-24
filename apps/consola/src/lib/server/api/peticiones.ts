// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Peticiones de despliegue del MCP guiado (request_approval). En las dos ediciones.
 *
 * Un agente con un token de alcance «propose» deja un borrador validado como
 * petición pendiente. Nada se despliega hasta que un administrador, con su
 * sesión en la consola (Ajustes → API → Requests), la aprueba. Un token nunca
 * aprueba: no hay ruta de la API ni herramienta del MCP que llegue a
 * aprobarPeticion, y la página que la llama exige una sesión de administrador.
 *
 * Al aprobar se vuelve a validar todo (el catálogo, la suscripción, la
 * licencia, el sensor o los puertos pueden haber cambiado desde que se pidió)
 * y cada trampa se pone por el alta normal (alta-consola.altaDeConsola, lo
 * mismo que el formulario), con la identidad del administrador en la
 * auditoría. Una petición caducada, rechazada o ya aplicada no se aprueba, y
 * dos administradores que aprueban a la vez no la aplican dos veces.
 *
 * El motivo y el objetivo los escribe el agente, y un agente puede haber leído
 * texto de un atacante: se guardan recortados y sin caracteres invisibles, y
 * la página los enseña escapados y marcados como escritos por un agente.
 */
import { and, count, desc, eq, gt, sql } from 'drizzle-orm';
import { db, schema as s } from '../db';
import type { PiezaPeticion, ResultadoPieza } from '../db/schema';
import { aplicarPiezas, paraAlta } from './aplicar';
import { auditar } from '../consultas';
import { validarParametros } from '@sugardaddy/contrato';
import { honeycosas } from '../catalogo';
import { armarBorrador, comprobarPiezas, puertosCon, type PiezaPedida } from './guiado';
import { INVISIBLES } from './recursos';
import { creadorVigente, type ContextoApi } from './tokens';

export const CADUCIDAD_PETICION_DIAS = 7;
/* Peticiones pendientes por token: un agente desbocado no llena la bandeja del administrador. */
export const MAX_PENDIENTES_POR_TOKEN = 20;
/* Y en todo el nodo: varios tokens juntos tampoco (cada pendiente se revalida al abrir la pestaña). */
export const MAX_PENDIENTES_NODO = 50;
/* Cuántas pendientes se revalidan a la vez al abrir la pestaña. */
const REVALIDAR_A_LA_VEZ = 4;
export const MAX_MOTIVO = 1000;
export const MAX_OBJETIVO = 500;

/* Lo que escribe el agente: sin invisibles ni controles (salvo el salto de línea), recortado. */
export function textoDeAgente(v: string, max: number): string {
	const t = v
		.replace(INVISIBLES, '')
		.replace(/\r\n?/g, '\n')
		.replace(/\n{3,}/g, '\n\n')
		.trim();
	return t.length > max ? t.slice(0, max) + '…' : t;
}

export type ResultadoPeticion =
	| {
			ok: true;
			id: string;
			caduca: Date;
			piezas: Awaited<ReturnType<typeof armarBorrador>>['piezas'];
	  }
	| { ok: false; error: string; errores?: { item: number; errors: string[] }[] };

/*
 * Guarda una petición: el borrador se valida aquí otra vez (no se fía de lo
 * que diga el agente que validó draft_deployment) y solo se guarda si pasa.
 */
export async function crearPeticion(
	ctx: ContextoApi,
	datos: { piezas: PiezaPedida[]; motivo: string; objetivo?: string },
	ahora = new Date()
): Promise<ResultadoPeticion> {
	/* La herramienta solo se ofrece a un token con «propose»; aquí se vuelve a mirar. */
	if (!ctx.alcance.includes('propose'))
		return { ok: false, error: 'This token lacks the propose scope.' };
	const motivo = textoDeAgente(datos.motivo, MAX_MOTIVO);
	if (!motivo) return { ok: false, error: 'reason: explain why these decoys should be deployed.' };
	const objetivo = datos.objetivo ? textoDeAgente(datos.objetivo, MAX_OBJETIVO) || null : null;
	const b = await armarBorrador(datos.piezas);
	if (!b.ok) return { ok: false, error: 'The draft is not valid.', errores: b.errores };
	const borrador = paraAlta(b.piezas);
	const caduca = new Date(ahora.getTime() + CADUCIDAD_PETICION_DIAS * 86_400_000);
	/*
	 * Contar y guardar a la vez: con el candado de la transacción (uno para todo
	 * el nodo, que las peticiones son pocas), dos request_approval simultáneos
	 * no pasan los dos el tope con la misma cuenta.
	 */
	const f = await db.transaction(async (tx) => {
		await tx.execute(sql`select pg_advisory_xact_lock(hashtext('peticiones_api'))`);
		const vivas = and(eq(s.peticionesApi.estado, 'pendiente'), gt(s.peticionesApi.caduca, ahora));
		const [{ suyas }] = await tx
			.select({ suyas: count() })
			.from(s.peticionesApi)
			.where(and(vivas, eq(s.peticionesApi.tokenId, ctx.tokenId)));
		if (suyas >= MAX_PENDIENTES_POR_TOKEN)
			return `This token already has ${MAX_PENDIENTES_POR_TOKEN} pending requests. Wait for an administrator to review them.`;
		const [{ todas }] = await tx.select({ todas: count() }).from(s.peticionesApi).where(vivas);
		if (todas >= MAX_PENDIENTES_NODO)
			return `This node already has ${MAX_PENDIENTES_NODO} pending requests. Wait for an administrator to review them.`;
		const [x] = await tx
			.insert(s.peticionesApi)
			.values({
				tokenId: ctx.tokenId,
				tokenNombre: ctx.nombre,
				creadorOid: ctx.creadorOid,
				creadorNombre: ctx.creadorNombre,
				creadorCorreo: ctx.creadorCorreo,
				creado: ahora,
				caduca,
				motivo,
				objetivo,
				borrador
			})
			.returning({ id: s.peticionesApi.id });
		return x;
	});
	if (typeof f === 'string') return { ok: false, error: f };
	/* A la auditoría, qué se pide; el texto del agente se queda en la petición. */
	await auditar(ctx.quien, 'API deployment requested', {
		token: ctx.tokenId,
		peticion: f.id,
		trampas: borrador.map((p) => ({ id: p.id, modulo: p.modulo, destino: p.destino }))
	});
	return { ok: true, id: f.id, caduca, piezas: b.piezas };
}

/* Las pendientes que aún valen: el contador del menú y el aviso de la consola. */
export async function peticionesPendientes(ahora = new Date()): Promise<number> {
	const [{ n }] = await db
		.select({ n: count() })
		.from(s.peticionesApi)
		.where(and(eq(s.peticionesApi.estado, 'pendiente'), gt(s.peticionesApi.caduca, ahora)));
	return n;
}

export type EstadoPeticion = 'pending' | 'expired' | 'applied' | 'partial' | 'rejected';
export const estadoDe = (
	f: Pick<typeof s.peticionesApi.$inferSelect, 'estado' | 'caduca'>,
	ahora = new Date()
): EstadoPeticion =>
	f.estado === 'aplicada'
		? 'applied'
		: f.estado === 'parcial'
			? 'partial'
			: f.estado === 'rechazada'
				? 'rejected'
				: f.caduca <= ahora
					? 'expired'
					: 'pending';

/*
 * Las peticiones para la página: las pendientes primero y, de cada una, lo
 * que se desplegaría exactamente. De las pendientes, además, lo que pasaría
 * si se aprobara ahora (comprobarPiezas): así el administrador ve antes de
 * pulsar si algo ha cambiado.
 */
export async function listarPeticiones(ahora = new Date(), limite = 100) {
	const filas = await db
		.select()
		.from(s.peticionesApi)
		.orderBy(
			sql`case when ${s.peticionesApi.estado} = 'pendiente' and ${s.peticionesApi.caduca} > ${ahora.toISOString()}::timestamptz then 0 else 1 end`,
			desc(s.peticionesApi.creado)
		)
		.limit(limite);
	const tokens = new Map(
		(filas.length
			? await db
					.select({
						id: s.tokensApi.id,
						revocado: s.tokensApi.revocado,
						caduca: s.tokensApi.caduca,
						creadorOid: s.tokensApi.creadorOid
					})
					.from(s.tokensApi)
			: []
		).map((t) => [t.id, t])
	);
	/*
	 * De una ya decidida o caducada no se comprueba nada: se enseña con el
	 * catálogo y los destinos de hoy (nombres, puertos y ajustes de serie).
	 */
	const catalogo = new Map(honeycosas().map((h) => [h.id, h]));
	const destinos = new Map(
		(filas.length
			? await db.select({ id: s.destinos.id, nombre: s.destinos.nombre }).from(s.destinos)
			: []
		).map((d) => [d.id, d.nombre])
	);
	const sinComprobar = (p: PiezaPeticion) => {
		const h = catalogo.get(p.modulo);
		const v = h && validarParametros(h.parametros, p.valores);
		return {
			module_name: h?.nombre ?? null,
			target_name: destinos.get(p.destino) ?? null,
			sensor: null,
			method_name: null,
			ports: h && p.via ? puertosCon(h, p.via, p.valores) : [],
			warnings: [] as string[],
			efectivos: v?.ok ? v.valor : p.valores
		};
	};
	/* Si el token vale hoy (también su creador): cada creador se mira una vez. */
	const creadores = new Map<string, boolean>();
	const tokenVale = async (id: string) => {
		const t = tokens.get(id);
		if (!t || t.revocado || (t.caduca && t.caduca <= ahora)) return false;
		if (!creadores.has(t.creadorOid))
			creadores.set(t.creadorOid, !(await creadorVigente(t.creadorOid, ahora)));
		return creadores.get(t.creadorOid)!;
	};
	/*
	 * Solo se revalidan las pendientes de un token que vale (las de uno que no
	 * no se pueden aprobar), y como mucho REVALIDAR_A_LA_VEZ a la vez: cada una
	 * corre el elector en su destino.
	 */
	const vales = new Map<string, boolean>();
	for (const f of filas) vales.set(f.id, await tokenVale(f.tokenId));
	const comprobadas = new Map<string, Awaited<ReturnType<typeof comprobarPiezas>>>();
	const cola = filas.filter((f) => estadoDe(f, ahora) === 'pending' && vales.get(f.id));
	await Promise.all(
		Array.from({ length: REVALIDAR_A_LA_VEZ }, async () => {
			for (let f = cola.shift(); f; f = cola.shift())
				comprobadas.set(f.id, await comprobarPiezas(f.borrador));
		})
	);
	return Promise.all(
		filas.map(async (f) => {
			const estado = estadoDe(f, ahora);
			const ahoraMismo = comprobadas.get(f.id) ?? null;
			return {
				id: f.id,
				estado,
				tokenNombre: f.tokenNombre,
				tokenVale: vales.get(f.id)!,
				creador: f.creadorNombre,
				creadorCorreo: f.creadorCorreo,
				creado: f.creado.toISOString(),
				caduca: f.caduca.toISOString(),
				motivo: f.motivo,
				objetivo: f.objetivo,
				decidida: f.decidida?.toISOString() ?? null,
				decididaPor: f.decididaPor,
				resultado: f.resultado,
				/* Lo que se desplegaría, con lo que diría el alta ahora (puertos, vía, avisos). */
				piezas: f.borrador.map((p, i) => {
					const hoy =
						ahoraMismo?.piezas.find((x) => x.id === p.id && x.destino === p.destino) ??
						sinComprobar(p);
					return {
						...p,
						moduloNombre: hoy.module_name,
						destinoNombre: hoy.target_name,
						sensor: hoy.sensor,
						viaNombre: hoy.method_name,
						puertos: hoy.ports,
						/* Los avisos del elector solo cuentan mientras se puede aprobar. */
						avisos: estado === 'pending' ? hoy.warnings : [],
						/* Con los de serie, como saldría (o salió). */
						ajustes: Object.fromEntries(
							Object.entries(hoy.efectivos).map(([k, v]) => [
								k,
								typeof v === 'string' ? v : JSON.stringify(v)
							])
						),
						errores:
							ahoraMismo && !ahoraMismo.ok
								? (ahoraMismo.errores.find((e) => e.item === i)?.errors ?? [])
								: []
					};
				}),
				valeAhora: ahoraMismo?.ok ?? false
			};
		})
	);
}

export type ResultadoDecision =
	| { ok: true; resultado?: ResultadoPieza[] }
	| { ok: false; error: string; errores?: { item: number; errors: string[] }[] };

const RE_ID = /^[0-9a-f-]{36}$/;

/* Por qué ya no se puede decidir: no existe, caducó o ya se decidió. */
async function noDecidible(id: string, ahora: Date): Promise<string | null> {
	const [f] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.id, id));
	if (!f) return 'That request does not exist.';
	const e = estadoDe(f, ahora);
	if (e === 'expired') return 'That request has expired: the agent has to ask again.';
	if (e === 'applied' || e === 'partial') return 'That request was already approved and applied.';
	if (e === 'rejected') return 'That request was already rejected.';
	return null;
}

/*
 * Aprobar (solo desde la consola, con la sesión de un administrador): valida
 * otra vez, se queda la petición para que nadie más la aplique y pone cada
 * trampa por el alta normal. Si al revalidar algo ya no vale, no se aplica
 * nada y la petición sigue pendiente: el administrador ve por qué y la rechaza.
 */
export async function aprobarPeticion(
	admin: { correo: string },
	id: string,
	ahora = new Date(),
	/* Solo para las pruebas: lo que pasa entre revalidar y reclamar (una revocación, otra alta). */
	entreMedias?: () => Promise<void>
): Promise<ResultadoDecision> {
	if (!RE_ID.test(id)) return { ok: false, error: 'That request does not exist.' };
	const no = await noDecidible(id, ahora);
	if (no) return { ok: false, error: no };
	const [f] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.id, id));
	/*
	 * Un token revocado o que ya no vale (su creador dejó de ser administrador)
	 * puede ser uno que se escapó: lo que pidió no se aprueba, se rechaza.
	 */
	const [t] = await db.select().from(s.tokensApi).where(eq(s.tokensApi.id, f.tokenId));
	if (!t || t.revocado || (t.caduca && t.caduca <= ahora))
		return {
			ok: false,
			error: 'The token that made this request was revoked or has expired: reject it.'
		};
	if (await creadorVigente(t.creadorOid, ahora))
		return {
			ok: false,
			error: 'The token that made this request is no longer valid (its creator): reject it.'
		};
	const c = await comprobarPiezas(f.borrador);
	if (!c.ok)
		return {
			ok: false,
			error: 'Something changed since the agent asked: this request cannot be applied as it is.',
			errores: c.errores
		};
	await entreMedias?.();
	/* Se la queda quien llega primero: otro que apruebe a la vez ya no la encuentra pendiente. */
	const [mia] = await db
		.update(s.peticionesApi)
		.set({ estado: 'aplicada', decidida: ahora, decididaPor: admin.correo })
		.where(
			and(
				eq(s.peticionesApi.id, id),
				eq(s.peticionesApi.estado, 'pendiente'),
				gt(s.peticionesApi.caduca, ahora),
				/*
				 * Y el token sigue sin revocar ni caducar en este mismo instante: una
				 * revocación entre la comprobación de arriba y aquí no se cuela.
				 */
				sql`exists (select 1 from ${s.tokensApi} t where t.id = ${s.peticionesApi.tokenId} and t.revocado is null and (t.caduca is null or t.caduca > ${ahora.toISOString()}::timestamptz))`
			)
		)
		.returning({ id: s.peticionesApi.id });
	if (!mia)
		return {
			ok: false,
			error:
				(await noDecidible(id, ahora)) ??
				'The token that made this request was revoked or has expired: reject it.'
		};
	/* El alta de siempre, con el administrador como quien la hace (aplicar.ts). */
	const resultado = await aplicarPiezas(admin.correo, f.borrador);
	/* Si alguna falló después de revalidar, la petición dice que se aplicó en parte. */
	const parcial = resultado.some((x) => x.resultado === 'fallida');
	await db
		.update(s.peticionesApi)
		.set({ resultado, ...(parcial ? { estado: 'parcial' as const } : {}) })
		.where(eq(s.peticionesApi.id, id));
	await auditar(admin.correo, 'API deployment request approved', {
		parcial,
		peticion: id,
		token: f.tokenId,
		tokenNombre: f.tokenNombre,
		pedidaPor: f.creadorCorreo,
		resultado
	});
	return { ok: true, resultado };
}

export async function rechazarPeticion(
	admin: { correo: string },
	id: string,
	ahora = new Date()
): Promise<ResultadoDecision> {
	if (!RE_ID.test(id)) return { ok: false, error: 'That request does not exist.' };
	const [f] = await db
		.update(s.peticionesApi)
		.set({ estado: 'rechazada', decidida: ahora, decididaPor: admin.correo })
		.where(
			and(
				eq(s.peticionesApi.id, id),
				eq(s.peticionesApi.estado, 'pendiente'),
				gt(s.peticionesApi.caduca, ahora)
			)
		)
		.returning({ tokenId: s.peticionesApi.tokenId, tokenNombre: s.peticionesApi.tokenNombre });
	if (!f) return { ok: false, error: (await noDecidible(id, ahora)) ?? 'Try again.' };
	await auditar(admin.correo, 'API deployment request rejected', {
		peticion: id,
		token: f.tokenId,
		tokenNombre: f.tokenNombre
	});
	return { ok: true };
}

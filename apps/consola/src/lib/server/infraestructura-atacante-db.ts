// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Guardar y leer la infraestructura del atacante (infraestructura-atacante.ts).
 * Se guarda al recibir cada evento (sensor.ts) y se lee en la ficha de la IP
 * y en la del incidente.
 */
import { and, desc, eq, inArray, isNotNull, sql } from 'drizzle-orm';
import type { Evento } from '@sugardaddy/contrato';
import { db, schema as s } from './db';
import type { ClaseInfra, InfraVista } from '../infraestructura-nombres';
import { ejecucionCebo, recolectar } from './infraestructura-atacante';

type Tx = Parameters<Parameters<typeof db.transaction>[0]>[0];

/* Lo de un evento ya guardado. Una baliza no: su `token` y su cuerpo son nuestros. */
export async function guardarInfraestructura(
	tx: Tx,
	e: Evento,
	ip: string | null
): Promise<number> {
	if (e.accion === 'baliza') return 0;
	const filas = recolectar(e.detalle).map((i) => ({ ...i, ip }));
	/* La IP que ejecutó la herramienta cebo, en la ficha de quien la descargó. */
	const cebo = ejecucionCebo(e.detalle, ip);
	if (cebo) filas.push({ ...cebo.infra, ip: cebo.ip });
	if (!filas.length) return 0;
	await tx
		.insert(s.infraestructuraAtacante)
		.values(
			filas.map((i) => ({
				evento: e.id,
				clase: i.clase,
				campo: i.campo,
				valor: i.valor,
				host: i.host,
				huella: i.huella,
				ip: i.ip,
				cuando: new Date(e.cuando)
			}))
		)
		.onConflictDoNothing();
	return filas.length;
}

const MAXIMO_VISTA = 200;

/*
 * Agrupada por clase y valor, lo más reciente arriba. Por IP o por usuario
 * (como los incidentes); lo de prueba no cuenta.
 */
export async function infraestructuraDe(
	por: { ip: string } | { usuario: string }
): Promise<InfraVista[]> {
	const filtro =
		'ip' in por
			? eq(s.infraestructuraAtacante.ip, por.ip)
			: inArray(
					s.infraestructuraAtacante.evento,
					db.select({ id: s.eventos.id }).from(s.eventos).where(eq(s.eventos.usuario, por.usuario))
				);
	const filas = await db
		.select({
			clase: s.infraestructuraAtacante.clase,
			valor: s.infraestructuraAtacante.valor,
			host: sql<string | null>`min(${s.infraestructuraAtacante.host})`,
			huella: sql<string | null>`min(${s.infraestructuraAtacante.huella})`,
			campos: sql<string[]>`array_agg(distinct ${s.infraestructuraAtacante.campo})`,
			eventos: sql<number>`count(distinct ${s.infraestructuraAtacante.evento})::int`,
			primera: sql<Date>`min(${s.infraestructuraAtacante.cuando})`,
			ultima: sql<Date>`max(${s.infraestructuraAtacante.cuando})`
		})
		.from(s.infraestructuraAtacante)
		.innerJoin(s.eventos, eq(s.eventos.id, s.infraestructuraAtacante.evento))
		.where(and(filtro, eq(s.eventos.prueba, false)))
		.groupBy(s.infraestructuraAtacante.clase, s.infraestructuraAtacante.valor)
		.orderBy(desc(sql`max(${s.infraestructuraAtacante.cuando})`))
		.limit(MAXIMO_VISTA);
	const huellas = [...new Set(filas.map((f) => f.huella).filter((h): h is string => !!h))];
	const otras = new Map<string, number>();
	if (huellas.length) {
		const ipActual = 'ip' in por ? por.ip : null;
		const r = await db
			.select({
				huella: s.infraestructuraAtacante.huella,
				ips: sql<number>`count(distinct ${s.infraestructuraAtacante.ip}) filter (where ${s.infraestructuraAtacante.ip} is distinct from ${ipActual})::int`
			})
			.from(s.infraestructuraAtacante)
			.where(
				and(
					inArray(s.infraestructuraAtacante.huella, huellas),
					isNotNull(s.infraestructuraAtacante.ip)
				)
			)
			.groupBy(s.infraestructuraAtacante.huella);
		for (const x of r) if (x.huella) otras.set(x.huella, x.ips);
	}
	return filas.map((f) => ({
		clase: f.clase as ClaseInfra,
		valor: f.valor,
		host: f.host,
		campos: (f.campos ?? []).sort(),
		eventos: f.eventos,
		primera: new Date(f.primera).toISOString(),
		ultima: new Date(f.ultima).toISOString(),
		otrasIps: f.huella ? (otras.get(f.huella) ?? 0) : 0
	}));
}

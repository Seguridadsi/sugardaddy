// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que hace falta para la cobertura de cumplimiento (cumplimiento.ts), leído
 * de la base: las trampas que están en marcha de verdad (desplegadas y
 * recibiendo, el mismo estado que ve el mapa), su entorno efectivo, las reglas
 * activas con respuesta automática que casan con cada una, las salidas de SIEM
 * activas y la evidencia de un periodo (eventos reales y ejecuciones).
 *
 * Solo lee. Lee las tablas de reglas y salidas directamente del esquema
 * compartido, sin importar el motor de respuesta ni las salidas, que no van en
 * Community: allí no hay ni lo uno ni lo otro, y la cobertura lo dice.
 */
import { and, eq, gte, isNull, max, sql } from 'drizzle-orm';
import { db, schema as s } from './db';
import { honeycosas, catalogoRespuestas } from './catalogo';
import { estadosVisibles, recibe } from './colocacion';
import { esCommunity } from './edicion';
import { calculoEnFondo, type CalculoEnFondo } from './calculo-en-fondo';
import { entornoDe, esEntorno } from '#lib/entorno.ts';
import {
	esSalidaSiem,
	type EntradaCobertura,
	type RespuestaAutomatica,
	type TrampaEnMarcha
} from './cumplimiento';

/* Los periodos que se pueden pedir, en días: el informe dice cuál es. */
export const PERIODOS = [30, 90, 180, 365] as const;
export const periodoDias = (v: string | null | undefined): number => {
	const n = Number(v);
	return (PERIODOS as readonly number[]).includes(n) ? n : 90;
};

/* Una regla casa con una trampa igual que en el motor (respuesta/motor.ts, casa()). */
export function casaRegla(
	regla: { trampas: string[] | null; entornos: string[] | null },
	trampa: string,
	entorno: string | null
): boolean {
	if (regla.trampas && !regla.trampas.includes(trampa)) return false;
	if (regla.entornos && (entorno === null || !regla.entornos.includes(entorno))) return false;
	return true;
}

export type DatosCobertura = EntradaCobertura & {
	nombres: Map<string, string>;
	desde: Date;
	hasta: Date;
	dias: number;
};

async function evidenciaDesde(desde: Date) {
	return db
		.select({
			trampa: s.eventos.trampa,
			n: sql<number>`count(*)::int`,
			ultimo: max(s.eventos.cuando)
		})
		.from(s.eventos)
		.where(
			and(gte(s.eventos.cuando, desde), eq(s.eventos.prueba, false), isNull(s.eventos.escaner))
		)
		.groupBy(s.eventos.trampa);
}

/*
 * La pantalla Compliance agrupaba en cada carga 30–365 días de eventos por trampa
 * (2–8 s en un nodo con 128 000 eventos al día). Para ver qué trampas tienen
 * evidencia vale el recuento de hace 5 minutos; el informe para auditores sigue
 * contando al momento.
 */
const evidencias = new Map<number, CalculoEnFondo<Awaited<ReturnType<typeof evidenciaDesde>>>>();
export function evidenciaDe(dias: number) {
	let c = evidencias.get(dias);
	if (!c) {
		c = calculoEnFondo(
			`cumplimiento-${dias}`,
			5 * 60_000,
			() => evidenciaDesde(new Date(Date.now() - dias * 86_400_000)),
			[]
		);
		evidencias.set(dias, c);
	}
	return c;
}
const evidenciaReciente = (dias: number) => evidenciaDe(dias).leerEsperando();

export async function datosCobertura(
	dias = 90,
	ahora = new Date(),
	enFondo = false
): Promise<DatosCobertura> {
	const community = esCommunity();
	const desde = new Date(ahora.getTime() - dias * 86_400_000);
	const catalogo = honeycosas();
	const porModulo = new Map(catalogo.map((h) => [h.id, h]));
	const nombres = new Map(catalogo.map((h) => [h.id, h.nombre]));
	/* El catálogo de respuestas no viaja en el árbol de Community: sin él, cada una por su id. */
	if (!community)
		try {
			for (const r of catalogoRespuestas()) nombres.set(r.id, r.nombre);
		} catch {
			/* sin modulos/respuestas */
		}

	const estados = await estadosVisibles(ahora.getTime());
	const trampasBd = await db
		.select({
			id: s.trampas.id,
			nombre: s.trampas.nombre,
			modulo: s.trampas.modulo,
			tipo: s.trampas.tipo,
			entorno: s.trampas.entorno,
			entornoSensor: s.sensores.entorno
		})
		.from(s.trampas)
		.innerJoin(s.sensores, eq(s.sensores.id, s.trampas.sensor));

	const reglas = community
		? []
		: (await db.select().from(s.reglas).where(eq(s.reglas.activa, true))).filter((r) =>
				r.respuestas.some((x) => x.modo === 'automatica')
			);

	/* La evidencia del periodo: lo que cuenta en el informe mensual (sin pruebas ni escáneres). */
	const eventos = enFondo ? await evidenciaReciente(dias) : await evidenciaDesde(desde);
	const evidencia = new Map(eventos.map((e) => [e.trampa, e]));

	const trampas: TrampaEnMarcha[] = [];
	for (const t of trampasBd) {
		const e = estados.get(t.id);
		if (!e || !recibe(e)) continue;
		const h = porModulo.get(t.modulo);
		const entorno = entornoDe(
			esEntorno(t.entorno) ? t.entorno : null,
			esEntorno(t.entornoSensor) ? t.entornoSensor : null
		);
		const ev = evidencia.get(t.id);
		trampas.push({
			id: t.id,
			nombre: t.nombre,
			modulo: t.modulo,
			nombreModulo: h?.nombre ?? t.modulo,
			/* La clase del manifiesto; si el módulo ya no está, la de la fila (contenedor = servicio). */
			clase: h?.siembra.clase ?? (t.tipo === 'contenedor' ? 'servicio' : t.tipo),
			externa: entorno === 'perimetro-web',
			reglasAutomaticas: reglas
				.filter((r) => casaRegla(r, t.id, entorno))
				.map((r) => r.nombre)
				.sort(),
			eventos: ev?.n ?? 0,
			ultimo: ev?.ultimo ?? null
		});
	}
	trampas.sort((a, b) => a.nombre.localeCompare(b.nombre));

	/* Las respuestas automáticas de las reglas activas, con lo que hicieron en el periodo. */
	const respuestas: RespuestaAutomatica[] = [];
	if (!community && reglas.length > 0) {
		const porRespuesta = new Map<string, string[]>();
		for (const r of reglas)
			for (const x of r.respuestas)
				if (x.modo === 'automatica')
					porRespuesta.set(x.modulo, [...(porRespuesta.get(x.modulo) ?? []), r.nombre]);
		const hechas = await db
			.select({
				respuesta: s.ejecuciones.respuesta,
				n: sql<number>`count(*)::int`,
				ultima: max(s.ejecuciones.cuando)
			})
			.from(s.ejecuciones)
			.where(and(gte(s.ejecuciones.cuando, desde), eq(s.ejecuciones.estado, 'ejecutada')))
			.groupBy(s.ejecuciones.respuesta);
		const porHecha = new Map(hechas.map((h) => [h.respuesta, h]));
		for (const [modulo, rs] of porRespuesta)
			respuestas.push({
				modulo,
				nombre: nombres.get(modulo) ?? modulo,
				reglas: [...new Set(rs)].sort(),
				ejecutadas: porHecha.get(modulo)?.n ?? 0,
				ultima: porHecha.get(modulo)?.ultima ?? null
			});
		respuestas.sort((a, b) => a.nombre.localeCompare(b.nombre));
	}

	const siem = community
		? []
		: (
				await db
					.select({ nombre: s.salidas.nombre, tipo: s.salidas.tipo })
					.from(s.salidas)
					.where(eq(s.salidas.activa, true))
			)
				.filter((x) => esSalidaSiem(x.tipo))
				.sort((a, b) => a.nombre.localeCompare(b.nombre));

	return { trampas, respuestas, siem, community, nombres, desde, hasta: ahora, dias };
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El paquete de diagnóstico para soporte (Ajustes → Diagnostics): recoge de la base
 * lo mínimo para que alguien de soporte entienda en qué estado está un nodo sin
 * pedirle nada más al cliente, y lo arma con `armarDiagnostico` (la lista blanca de
 * diagnostico-formato.ts). Solo lee. Cada descarga queda en la auditoría con el
 * SHA-256 del fichero, y el cliente puede abrirlo antes de mandarlo: es un JSON.
 *
 * Va en las dos ediciones: no depende de nada de pago (sensores, trampas, salidas,
 * respuestas y avisos de salud son tablas comunes).
 */
import { createHash } from 'node:crypto';
import { desc, gte } from 'drizzle-orm';
import { env } from '#lib/server/entorno.ts';
import { db, schema as s } from './db';
import { auditar } from './consultas';
import { ultimasMuestras } from './salud-maquina';
import {
	armarDiagnostico,
	serializarDiagnostico,
	type EntradaDiagnostico,
	type EntradaMuestra
} from './diagnostico-formato';

const ARRANQUE = new Date();
export const ACCION_DIAGNOSTICO = 'diagnostic package downloaded';

/* Cuánto se mira atrás en las órdenes y los errores. */
const VENTANA_DIAS = 14;

export async function recogerDiagnostico(): Promise<EntradaDiagnostico> {
	const desde = new Date(Date.now() - VENTANA_DIAS * 86_400_000);
	const sensores = await db.select().from(s.sensores);
	const muestras = [...(await ultimasMuestras()).values()] as EntradaMuestra[];
	const trampas = await db.select().from(s.trampas);
	const ejecuciones = await db
		.select()
		.from(s.ejecuciones)
		.where(gte(s.ejecuciones.cuando, desde))
		.orderBy(desc(s.ejecuciones.cuando))
		.limit(200);
	const salidas = await db.select().from(s.salidas);
	const avisosSalud = await db.select().from(s.avisosSalud);
	let postgres: string | null = null;
	try {
		const [r] = await db.$client<{ v: string }[]>`SELECT version() AS v`;
		postgres = r?.v ?? null;
	} catch {
		postgres = null;
	}
	return {
		generado: new Date(),
		version: env.SUGARDADDY_VERSION ?? 'dev',
		edicion: env.EDICION === 'community' ? 'community' : 'cloud',
		nodo: {
			node: process.version,
			plataforma: `${process.platform}-${process.arch}`,
			arranque: ARRANQUE,
			postgres
		},
		sensores: sensores.map((x) => ({
			id: x.id,
			nombre: x.nombre,
			remoto: x.remoto,
			entorno: x.entorno,
			retirado: x.retirado,
			ultimoLatido: x.ultimoLatido,
			version: x.version,
			versionAgente: x.versionAgente,
			registroPrivado: x.registroPrivado,
			configuracion: x.configuracion ?? null,
			capacidades: x.capacidades
				? {
						motor: (x.capacidades.motor ?? null) as Record<string, unknown> | null,
						hechos: x.capacidades.hechos ?? {},
						cuando: x.capacidades.cuando
					}
				: null
		})),
		muestras,
		trampas: trampas.map((t) => ({
			id: t.id,
			nombre: t.nombre,
			modulo: t.modulo,
			tipo: t.tipo,
			sensor: t.sensor,
			activo: t.activo,
			via: t.via,
			ejecutor: t.ejecutor,
			colocacion: t.colocacion,
			colocacionMotivo: t.colocacionMotivo,
			colocacionCuando: t.colocacionCuando,
			comprobada: t.comprobada
		})),
		ejecuciones: ejecuciones.map((x) => ({
			respuesta: x.respuesta,
			modo: x.modo,
			estado: x.estado,
			motivo: x.motivo,
			cuando: x.cuando,
			retirada: x.retirada
		})),
		salidas: salidas.map((x) => ({
			id: x.id,
			tipo: x.tipo,
			activa: x.activa,
			enviados: x.enviados,
			fallosSeguidos: x.fallosSeguidos,
			ultimoEnvio: x.ultimoEnvio,
			ultimoError: x.ultimoError,
			ultimoErrorCuando: x.ultimoErrorCuando
		})),
		avisosSalud: avisosSalud.map((a) => ({ clave: a.clave, codigo: a.codigo, desde: a.desde }))
	};
}

/* El fichero, listo para descargar, y su hash; queda en la auditoría. */
export async function generarDiagnostico(quien: string, nombres = false) {
	const cuerpo = serializarDiagnostico(armarDiagnostico(await recogerDiagnostico(), { nombres }));
	const sha256 = createHash('sha256').update(cuerpo).digest('hex');
	await auditar(quien, ACCION_DIAGNOSTICO, { bytes: Buffer.byteLength(cuerpo), sha256, nombres });
	return { cuerpo, sha256 };
}

export async function historialDiagnosticos(limite = 20) {
	const filas = await db.$client<
		{ id: number; cuando: Date; quien: string; detalle: Record<string, unknown> }[]
	>`
		SELECT id::float8 AS id, cuando, quien, detalle FROM auditoria
		WHERE accion = ${ACCION_DIAGNOSTICO} ORDER BY id DESC LIMIT ${limite}`;
	return filas;
}

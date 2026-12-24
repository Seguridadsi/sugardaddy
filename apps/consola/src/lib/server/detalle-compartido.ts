// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El detalle de los eventos que sube el nodo al panel si el administrador lo ha encendido
 * en Settings (ajuste `compartir-detalle`, apagado de serie): cada evento con su contenido
 * (ruta, prompt, user-agent…), para el mapa de ataques privado de SeguridadSI
 * (/intelligence/attacks del panel). El panel solo lo acepta de los clientes que son de
 * SeguridadSI (SD_MAPA_PROPIOS); a los demás les contesta 403 y aquí se descarta.
 *
 * Lo que sale, y lo que no (lo mismo que deja fuera la inteligencia, inteligencia.ts):
 * ni pruebas, ni el canario, ni balizas, ni lo apartado por un pentest, un origen conocido
 * o un falso positivo, ni IPs privadas, ni lo de la lista blanca. Los escáneres conocidos
 * sí, con su nombre. Nunca la contraseña ni el sobre de credenciales (`credencial`): solo
 * la máscara, y la línea con los secretos tapados (@sugardaddy/canal, lineaCompartible).
 */
import { and, asc, eq, isNotNull, ne, sql } from 'drizzle-orm';
import {
	contenidaEn,
	DETALLE_POR_VUELTA,
	esIpPublica,
	lineaCompartible,
	type DetalleEvento
} from '@sugardaddy/canal';
import { agenteDeQuien } from '#lib/agente-compartido.ts';
import { quienEs } from '#lib/quien-es.ts';
import { db, schema as s } from './db';
import { auditar } from './consultas';
import { geo } from './geo';
import { blancas, noApartadoDeInteligencia } from './inteligencia';

/*
 * Hasta dónde se ha mirado: (recibido, id). Solo con «recibido» no basta: los eventos de
 * una misma entrega comparten la hora de su transacción, y con el tope de cada vuelta la
 * marca se quedaría a mitad de un grupo y se saltaría el resto. recibido va en texto, con
 * los microsegundos de Postgres, como las marcas de inteligencia.ts.
 */
export type MarcaDetalle = { hasta: string; id: string };

const CLAVE = 'detalle';
const RECHAZADO = 'detalle-rechazado';
const UUID_CERO = '00000000-0000-0000-0000-000000000000';
/* Con este id, la marca cubre todo lo recibido hasta `hasta` inclusive. */
export const UUID_MAXIMO = 'ffffffff-ffff-ffff-ffff-ffffffffffff';
/* Lo más viejo que se sube, también al encenderlo por primera vez: lo que el panel guarda. */
export const VENTANA_DETALLE_MS = 30 * 86_400_000;

export async function marcaDetalle(ahora = new Date()): Promise<MarcaDetalle> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	const m = f?.valor as Partial<MarcaDetalle> | undefined;
	const ventana = new Date(ahora.getTime() - VENTANA_DETALLE_MS);
	if (!m?.hasta || !(new Date(m.hasta) >= ventana))
		return { hasta: ventana.toISOString(), id: UUID_CERO };
	return { hasta: m.hasta, id: typeof m.id === 'string' ? m.id : UUID_MAXIMO };
}

export async function marcarDetalle(m: MarcaDetalle) {
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE, valor: m })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor: m } });
}

const textoRecibido = sql<string>`to_char(${s.eventos.recibido} at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`;

/* Lo que se subiría ahora (como mucho `limite`) y hasta dónde mover la marca después. */
export async function detallePendiente(limite = DETALLE_POR_VUELTA, ahora = new Date()) {
	const desde = await marcaDetalle(ahora);
	const despues = sql`(${s.eventos.recibido}, ${s.eventos.id}) > (${desde.hasta}::timestamptz, ${desde.id}::uuid)`;
	/* Antes de leer, como indicadoresPendientes: lo que llegue entre medias se mira en la siguiente. */
	const [{ ultimo }] = await db
		.select({
			ultimo: sql<
				string | null
			>`to_char(max(${s.eventos.recibido}) at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`
		})
		.from(s.eventos)
		.where(despues);
	const filas = await db
		.select({
			id: s.eventos.id,
			recibido: textoRecibido,
			cuando: s.eventos.cuando,
			trampa: s.eventos.trampa,
			modulo: s.eventos.modulo,
			tipo: s.eventos.tipo,
			accion: s.eventos.accion,
			severidad: s.eventos.severidad,
			ip: s.eventos.ip,
			usuario: s.eventos.usuario,
			conexionEstablecida: s.eventos.conexionEstablecida,
			contrasenaMascara: s.eventos.contrasenaMascara,
			alerta: s.eventos.alerta,
			escaner: s.eventos.escaner,
			atacanteClase: s.eventos.atacanteClase,
			atacante: s.eventos.atacante,
			linea: s.eventos.linea,
			remoto: s.sensores.remoto,
			direccion: s.sensores.direccion
		})
		.from(s.eventos)
		.leftJoin(s.sensores, eq(s.sensores.id, s.eventos.sensor))
		.where(
			and(
				despues,
				eq(s.eventos.prueba, false),
				eq(s.eventos.canario, false),
				ne(s.eventos.accion, 'baliza'),
				isNotNull(s.eventos.ip),
				noApartadoDeInteligencia()
			)
		)
		.orderBy(asc(s.eventos.recibido), asc(s.eventos.id))
		.limit(limite);
	/*
	 * Lleno: hasta el último leído, y lo que quede va en la siguiente vuelta. Si no, todo lo
	 * recibido hasta `ultimo`, se suba o no (si no, con solo balizas no avanzaría nunca).
	 */
	const ultimaFila = filas.at(-1);
	const hasta: MarcaDetalle =
		filas.length >= limite && ultimaFila
			? { hasta: ultimaFila.recibido, id: ultimaFila.id }
			: ultimo
				? { hasta: ultimo, id: UUID_MAXIMO }
				: desde;
	const blanca = await blancas(ahora);
	const paises = new Map<string, string | null>();
	const paisDelSensor = (f: (typeof filas)[number]) => {
		if (!f.remoto || !f.direccion) return null;
		if (!paises.has(f.direccion))
			paises.set(f.direccion, esIpPublica(f.direccion) ? (geo(f.direccion)?.pais ?? null) : null);
		return paises.get(f.direccion) ?? null;
	};
	const eventos: DetalleEvento[] = [];
	for (const f of filas) {
		if (!f.ip || !esIpPublica(f.ip) || contenidaEn(f.ip, blanca)) continue;
		const linea = lineaCompartible(f.linea);
		const d = linea?.detalle;
		const detalle =
			d && typeof d === 'object' && !Array.isArray(d) ? (d as Record<string, unknown>) : null;
		/* Los de antes de la 0076 no tienen quién guardado: se calcula al leer, como en la lista. */
		const quien = f.atacanteClase
			? { clase: f.atacanteClase, nombre: f.atacante ?? '' }
			: quienEs(detalle);
		eventos.push({
			id: f.id,
			cuando: f.cuando.toISOString(),
			trampa: f.trampa,
			modulo: f.modulo,
			tipo: f.tipo,
			accion: f.accion,
			severidad: f.severidad,
			ip: f.ip,
			usuario: f.usuario,
			conexionEstablecida: f.conexionEstablecida,
			contrasenaMascara: f.contrasenaMascara,
			alerta: f.alerta,
			escaner: f.escaner,
			quienClase: quien?.clase ?? null,
			quienNombre: quien?.nombre || null,
			agente: agenteDeQuien(quien),
			paisSensor: paisDelSensor(f),
			linea
		});
	}
	return { eventos, hasta };
}

/*
 * El panel no acepta el detalle de este cliente (no es de SeguridadSI): se descarta lo
 * leído y se apunta en la auditoría una sola vez, no en cada vuelta.
 */
export async function detalleRechazado() {
	const [ya] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, RECHAZADO));
	if (ya) return;
	await db
		.insert(s.ajustes)
		.values({ clave: RECHAZADO, valor: { desde: new Date().toISOString() } })
		.onConflictDoNothing();
	await auditar('Central', 'full event detail not accepted by Central', {
		motivo: 'Central only accepts full event detail from sensors operated by SeguridadSI'
	});
}

/* Lo acepta otra vez: si un día vuelve a rechazarlo, se apunta de nuevo. */
export async function detalleAceptado() {
	await db.delete(s.ajustes).where(eq(s.ajustes.clave, RECHAZADO));
}

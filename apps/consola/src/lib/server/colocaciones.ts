// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El inventario de colocaciones (D7, docs/diseno/inventario-colocaciones.md): cada copia de un
 * cebo puesta en algún sitio, con su ruta exacta, la versión de la plantilla, cuándo se sembró,
 * su caducidad y su rotación, y cómo y cuándo se retiró. Es historia: la fila sobrevive a su
 * trampa y nunca se borra (se va con la conservación de la auditoría, no antes).
 *
 * Quien cambia el estado de una trampa sembrada (alta, «Ya está hecho», retirar, «Ya lo he
 * quitado», un conector que coloca o retira) llama aquí dentro de su misma transacción: la
 * trampa y su inventario no pueden contar cosas distintas.
 *
 * Es de la edición Community: vale para lo que se siembra a mano. Lo que coloca un conector
 * (SharePoint, OneDrive) es de Cloud y vive en conectores/.
 */
import { createHash, randomBytes } from 'node:crypto';
import { and, desc, eq, inArray, lte, ne, notInArray, sql } from 'drizzle-orm';
import {
	origenEvidencia,
	type Honeycosa,
	type OrigenEvidencia,
	type PasosGenerados
} from '@sugardaddy/contrato';
import { honeycosas } from './catalogo';
import { db, schema as s } from './db';
import type { EstadoColocacion, ReferenciaColocacion } from './db/schema';
import type { Bd, Tx } from './destinos';

/* Las que aún cuentan como puestas o por poner: las demás son historia. */
export const ABIERTAS: readonly EstadoColocacion[] = [
	'pendiente',
	'colocada',
	'retirando',
	'perdida'
];

/* Lo que ve el cliente de cada estado. */
export const ETIQUETA_COLOCACION: Readonly<Record<EstadoColocacion, string>> = {
	pendiente: 'Not placed yet',
	colocada: 'Placed',
	retirando: 'Being removed',
	retirada: 'Removed',
	sustituida: 'Replaced by rotation',
	perdida: 'Missing'
};

/* Por qué se retiró. */
export const RETIRADA_POR: Readonly<Record<string, string>> = {
	manual: 'Removed by a user',
	caducada: 'Expired',
	rotada: 'Rotated',
	'trampa-retirada': 'Its honeypot was removed',
	'rotacion-cancelada': 'Rotation cancelled'
};

/* La de una rotación a mano que espera a que el cliente sustituya la copia (rotacion-manual.ts). */
export const ETIQUETA_ROTANDO = 'Rotation: waiting for the replacement';

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/* placement_id: «col-» y 16 caracteres base32 (80 bits). */
export function idColocacion(): string {
	const b = randomBytes(16);
	let x = '';
	for (let i = 0; i < 16; i++) x += BASE32[b[i] & 31];
	return `col-${x}`;
}

/* «modulo@versionModulo»: con qué versión de la plantilla se acuñó. */
export const versionPlantilla = (h: Pick<Honeycosa, 'id' | 'versionModulo'>) =>
	`${h.id}@${h.versionModulo}`;

/*
 * La ruta exacta de lo sembrado: la «ruta» que se dio al ponerla y, si es una carpeta, el nombre
 * del fichero detrás, con el separador que ya usa (\ en Windows). Sin ruta, lo que haya; sin
 * nada, «(not recorded)», que es lo que deja también la migración de las de antes.
 */
export function ubicacionDe(parametros: Record<string, unknown>, nombre?: string | null): string {
	const ruta = typeof parametros.ruta === 'string' ? parametros.ruta.trim() : '';
	if (!ruta) return nombre ? nombre : '(not recorded)';
	if (!nombre || ruta.endsWith(nombre)) return ruta;
	const sep = ruta.includes('\\') && !ruta.startsWith('http') ? '\\' : '/';
	return ruta.replace(/[\\/]+$/, '') + sep + nombre;
}

/*
 * Abre la colocación de una trampa recién dada de alta (o la de una rotación, con
 * «sustituye»). Copia el nombre, el módulo y el destino: la fila sigue diciendo qué hubo
 * aunque la trampa se retire.
 */
export async function abrirColocacion(
	tx: Bd,
	v: {
		trampa: { id: string; nombre: string; modulo: string; via: string; ejecutor: string };
		destino: { id: string; nombre: string } | null;
		honeycosa?: Pick<Honeycosa, 'id' | 'versionModulo'>;
		ubicacion: string;
		baliza?: { token: string; sha256?: string | null } | null;
		estado?: 'pendiente' | 'colocada';
		referencia?: ReferenciaColocacion | null;
		sustituye?: string | null;
		/* Rotación a mano: los pasos que la ponen y hasta cuándo avisa aún la que sustituye. */
		pasos?: PasosGenerados | null;
		graciaHasta?: Date | null;
		ahora?: Date;
	}
): Promise<string> {
	const id = idColocacion();
	const estado = v.estado ?? 'pendiente';
	await tx.insert(s.colocaciones).values({
		id,
		trampa: v.trampa.id,
		trampaNombre: v.trampa.nombre,
		modulo: v.trampa.modulo,
		destino: v.destino?.id ?? null,
		destinoNombre: v.destino?.nombre ?? null,
		baliza: v.baliza?.token ?? null,
		via: v.trampa.via,
		ejecutor: v.trampa.ejecutor,
		ubicacion: v.ubicacion.slice(0, 1000),
		referencia: v.referencia ?? null,
		plantillaVersion: v.honeycosa ? versionPlantilla(v.honeycosa) : null,
		sha256: v.baliza?.sha256 ?? null,
		estado,
		sembrada: estado === 'colocada' ? (v.ahora ?? new Date()) : null,
		vista: estado === 'colocada' ? (v.ahora ?? new Date()) : null,
		sustituye: v.sustituye ?? null,
		pasos: v.pasos ?? null,
		graciaHasta: v.graciaHasta ?? null
	});
	return id;
}

/* Las abiertas de una trampa: casi siempre una. */
const deTrampa = (trampa: string) =>
	and(eq(s.colocaciones.trampa, trampa), inArray(s.colocaciones.estado, [...ABIERTAS]));

/* «Ya está hecho» o un conector que ya la ha subido: la pendiente pasa a colocada. */
export async function marcarColocada(
	tx: Bd,
	trampa: string,
	v: { referencia?: ReferenciaColocacion; ubicacion?: string; ahora?: Date } = {}
): Promise<void> {
	const ahora = v.ahora ?? new Date();
	await tx
		.update(s.colocaciones)
		.set({
			estado: 'colocada',
			motivo: null,
			sembrada: ahora,
			vista: ahora,
			...(v.referencia ? { referencia: v.referencia } : {}),
			...(v.ubicacion ? { ubicacion: v.ubicacion.slice(0, 1000) } : {})
		})
		.where(and(eq(s.colocaciones.trampa, trampa), eq(s.colocaciones.estado, 'pendiente')));
}

/* Retirada confirmada (manual@1): hasta que alguien diga que ya no está, «retirando». */
export async function marcarRetirando(tx: Bd, trampa: string): Promise<void> {
	await tx
		.update(s.colocaciones)
		.set({ estado: 'retirando' })
		.where(
			and(
				eq(s.colocaciones.trampa, trampa),
				inArray(s.colocaciones.estado, ['pendiente', 'colocada', 'perdida'])
			)
		);
}

/* Ya no está: se cierra con quién o qué la retiró. Antes de borrar la trampa. */
export async function marcarRetirada(
	tx: Bd,
	trampa: string,
	por: keyof typeof RETIRADA_POR,
	ahora = new Date()
): Promise<void> {
	await tx
		.update(s.colocaciones)
		.set({ estado: 'retirada', retirada: ahora, retiradaPor: por })
		.where(deTrampa(trampa));
}

/* Un conector ha visto que lo colocado ya no está, o que ha vuelto. */
export async function marcarVista(
	tx: Bd,
	id: string,
	v: { esta: boolean; motivo?: string | null; ahora?: Date }
): Promise<void> {
	const ahora = v.ahora ?? new Date();
	await tx
		.update(s.colocaciones)
		.set(
			v.esta
				? { estado: 'colocada', motivo: null, vista: ahora, mirada: ahora }
				: { estado: 'perdida', motivo: v.motivo ?? 'colocacion.perdida', mirada: ahora }
		)
		.where(and(eq(s.colocaciones.id, id), inArray(s.colocaciones.estado, ['colocada', 'perdida'])));
}

/* Cada cuánto mira un conector que lo colocado siga ahí: lo puesto y lo que se dio por perdido. */
export const MIRAR_COLOCADAS_MS = 6 * 60 * 60_000;

/*
 * ¿Toca volver a mirar esta colocación? Una «Missing» se recomprueba con la misma cadencia que
 * una puesta, para que se arregle sola cuando alguien devuelve el fichero o el script: la
 * cadencia sale de la última vez que se miró (`mirada`), no de la última que estaba (`vista`).
 */
export function tocaMirar(
	c: { vista: Date | null; mirada: Date | null },
	ahora: Date,
	cada = MIRAR_COLOCADAS_MS
): boolean {
	const ultima = c.mirada ?? c.vista;
	return !ultima || ultima.getTime() <= ahora.getTime() - cada;
}

/* Códigos con que un conector degrada una trampa cuando lo colocado desaparece o lo cambian. */
const CODIGOS_DE_PERDIDA = ['conector.perdida', 'conector.cambiada', 'intune.perdida'];

/*
 * Lo colocado ha vuelto a estar: la trampa que se degradó por perderse recupera su estado
 * (comprobada si ya había recibido algún evento suyo, puesta si no) y pierde el motivo.
 */
export async function trampaRecuperada(tx: Bd, trampa: string, ahora = new Date()): Promise<void> {
	await tx
		.update(s.trampas)
		.set({
			colocacion: sql`case when ${s.trampas.comprobada} is not null then 'comprobada' else 'colocada' end`,
			colocacionMotivo: null,
			colocacionCuando: ahora
		})
		.where(
			and(
				eq(s.trampas.id, trampa),
				eq(s.trampas.colocacion, 'degradada'),
				inArray(s.trampas.colocacionMotivo, CODIGOS_DE_PERDIDA)
			)
		);
}

/* Rotar: la vieja queda sustituida (retirada por «rotada») y la nueva la nombra. */
export async function marcarSustituida(tx: Bd, id: string, ahora = new Date()): Promise<void> {
	await tx
		.update(s.colocaciones)
		.set({ estado: 'sustituida', retirada: ahora, retiradaPor: 'rotada' })
		.where(eq(s.colocaciones.id, id));
}

/*
 * Mientras está por poner se puede cambiar de datos o de sitio, y una puesta se puede mover
 * de destino (está en otra máquina): el inventario lo sigue en sus abiertas.
 */
export async function actualizarPendiente(
	tx: Bd,
	trampa: string,
	v: { nombre?: string; ubicacion?: string; destino?: { id: string; nombre: string } }
): Promise<void> {
	const cambios = {
		...(v.nombre ? { trampaNombre: v.nombre } : {}),
		...(v.ubicacion ? { ubicacion: v.ubicacion.slice(0, 1000) } : {}),
		...(v.destino ? { destino: v.destino.id, destinoNombre: v.destino.nombre } : {})
	};
	if (!Object.keys(cambios).length) return;
	await tx.update(s.colocaciones).set(cambios).where(deTrampa(trampa));
}

/*
 * Lo que toca hacer con una colocación según la política de su trampa: caducada (pasó
 * «caduca») o con la rotación vencida (sembrada hace rotar_dias o más). Puro.
 */
export function vencimientos(
	c: { estado: string; sembrada: Date | null },
	p: { caduca: Date | null; rotarDias: number | null },
	ahora = new Date()
): { caducada: boolean; rotarEl: Date | null; rotacionVencida: boolean } {
	const puesta = c.estado === 'colocada' || c.estado === 'perdida';
	const caducada = puesta && !!p.caduca && p.caduca.getTime() <= ahora.getTime();
	const rotarEl =
		puesta && c.sembrada && p.rotarDias
			? new Date(c.sembrada.getTime() + p.rotarDias * 86_400_000)
			: null;
	return { caducada, rotarEl, rotacionVencida: !!rotarEl && rotarEl.getTime() <= ahora.getTime() };
}

/*
 * La política que se escribe en la ficha (pestaña Placement): la fecha de caducidad
 * (AAAA-MM-DD, el final de ese día en UTC; vacía = no caduca) y cada cuántos días rota
 * (1 a 3650; vacío = no rota). Puro.
 */
export function leerPolitica(
	f: FormData,
	ahora = new Date()
): { ok: true; caduca: Date | null; rotarDias: number | null } | { ok: false; error: string } {
	const fecha = String(f.get('caduca') ?? '').trim();
	const dias = String(f.get('rotarDias') ?? '').trim();
	let caduca: Date | null = null;
	if (fecha) {
		if (!/^\d{4}-\d{2}-\d{2}$/.test(fecha))
			return { ok: false, error: 'Expiry date: use the format YYYY-MM-DD.' };
		caduca = new Date(`${fecha}T23:59:59.000Z`);
		if (Number.isNaN(caduca.getTime()) || caduca.toISOString().slice(0, 10) !== fecha)
			return { ok: false, error: 'Expiry date: that date does not exist.' };
		if (caduca.getTime() <= ahora.getTime())
			return { ok: false, error: 'Expiry date: it has to be in the future.' };
	}
	let rotarDias: number | null = null;
	if (dias) {
		if (!/^\d{1,4}$/.test(dias) || Number(dias) < 1 || Number(dias) > 3650)
			return { ok: false, error: 'Rotation: a number of days between 1 and 3650.' };
		rotarDias = Number(dias);
	}
	return { ok: true, caduca, rotarDias };
}

/* Fija la política de una trampa sembrada, con su línea en la auditoría. */
export async function fijarPolitica(
	quien: string,
	trampa: string,
	p: { caduca: Date | null; rotarDias: number | null }
): Promise<'hecho' | 'no-existe' | 'contenedor'> {
	return db.transaction(async (tx: Tx) => {
		const [t] = await tx
			.select({
				id: s.trampas.id,
				tipo: s.trampas.tipo,
				caduca: s.trampas.caduca,
				rotarDias: s.trampas.rotarDias
			})
			.from(s.trampas)
			.where(eq(s.trampas.id, trampa))
			.for('update');
		if (!t) return 'no-existe';
		if (t.tipo === 'contenedor') return 'contenedor';
		await tx.update(s.trampas).set(p).where(eq(s.trampas.id, trampa));
		await tx.insert(s.auditoria).values({
			quien,
			accion: 'decoy placement policy changed',
			detalle: {
				id: trampa,
				caduca: p.caduca?.toISOString() ?? null,
				rotarDias: p.rotarDias,
				antes: { caduca: t.caduca?.toISOString() ?? null, rotarDias: t.rotarDias }
			}
		});
		return 'hecho';
	});
}

export type FilaInventario = {
	id: string;
	trampa: string | null;
	trampaNombre: string;
	modulo: string;
	destino: string | null;
	destinoNombre: string | null;
	ejecutor: string;
	ubicacion: string;
	web: string | null;
	plantillaVersion: string | null;
	/* De dónde sale la prueba de este ejemplar (por su vía); nula si el módulo ya no está en el catálogo. */
	origenEvidencia: OrigenEvidencia | null;
	estado: EstadoColocacion;
	etiqueta: string;
	motivo: string | null;
	sembrada: string | null;
	vista: string | null;
	caduca: string | null;
	rotarDias: number | null;
	rotarEl: string | null;
	caducada: boolean;
	rotacionVencida: boolean;
	sustituye: string | null;
	/* Rotación a mano: hasta cuándo avisa el token de la que sustituye, y quién la confirmó. */
	graciaHasta: string | null;
	confirmadaPor: string | null;
	/* Tiene una rotación a mano en curso que la sustituirá (la nueva espera al cliente). */
	rotando: boolean;
	retirada: string | null;
	retiradaPor: string | null;
	/* El código de por qué se retiró (manual, caducada, rotada, trampa-retirada): la API y el CSV. */
	retiradaCodigo: string | null;
	sha256: string | null;
	/* Adónde avisa su baliza: «Sensor <nombre>», «Relay» o «Removed receiver»; nula sin baliza. */
	receptor: string | null;
	/* El registro del ejemplar (D7): ver idsDeEjemplar, validacionDe y evidenciaDe. */
	tokenId: string | null;
	artifactId: string | null;
	validacion: ValidacionColocacion | null;
	evidencia: EvidenciaColocacion;
};

/*
 * Identificadores del ejemplar que se pueden compartir sin regalar nada (D7: `token_id`,
 * `artifact_id`). El token de la baliza es lo que dispara el aviso: nunca sale tal cual, solo
 * su huella (`tok-` y 16 hex del SHA-256 del token), que sirve para citarlo y no para
 * activarlo. El del documento es `art-` y los 16 primeros hex del SHA-256 del fichero
 * colocado: quien lo tenga puede comprobarlo con `sha256sum`, y un documento acuñado otra
 * vez con la plantilla de hoy (aunque conserve el token) es otro ejemplar.
 */
export function idsDeEjemplar(
	token: string | null,
	sha256: string | null
): { tokenId: string | null; artifactId: string | null } {
	return {
		tokenId: token ? `tok-${createHash('sha256').update(token).digest('hex').slice(0, 16)}` : null,
		artifactId:
			sha256 && /^[0-9a-f]{16,}$/i.test(sha256) ? `art-${sha256.slice(0, 16).toLowerCase()}` : null
	};
}

/* La última prueba de punta a punta de la trampa (canario.ts), solo de la colocación abierta. */
export type ValidacionColocacion = {
	resultado: 'passed' | 'failed' | 'manual' | 'not_testable' | 'error';
	comprobada: string;
	ultimoOk: string | null;
	segundos: number | null;
	fallosSeguidos: number;
};

const RESULTADO_CANARIO: Record<string, ValidacionColocacion['resultado']> = {
	ok: 'passed',
	'no-llego': 'failed',
	manual: 'manual',
	'no-se-puede': 'not_testable',
	error: 'error'
};

/*
 * Las señales que ha dado la trampa mientras esta copia estuvo puesta (de su siembra a su
 * retirada), sin los toques de prueba, y el último evento para abrirlo. Es la cadena de
 * evidencias por ejemplar: cada evento ya va encadenado y firmado (eventos.hash).
 */
export type EvidenciaColocacion = {
	senales: number;
	primera: string | null;
	ultima: string | null;
	ultimoEvento: string | null;
	pruebas: number;
};

const SIN_EVIDENCIA: EvidenciaColocacion = {
	senales: 0,
	primera: null,
	ultima: null,
	ultimoEvento: null,
	pruebas: 0
};

/*
 * El inventario para la pestaña Placements: primero las abiertas y después la historia,
 * cada grupo de la más nueva a la más vieja. Con la política de su trampa (si sigue).
 * historia: cuántas cerradas como mucho (las abiertas van todas).
 */
export async function inventario(
	v: { trampa?: string; historia?: number } = {},
	bd: Bd = db,
	ahora = new Date()
): Promise<FilaInventario[]> {
	const filtro = v.trampa ? eq(s.colocaciones.trampa, v.trampa) : undefined;
	const columnas = {
		c: s.colocaciones,
		caduca: s.trampas.caduca,
		rotarDias: s.trampas.rotarDias
	};
	const abiertas = await bd
		.select(columnas)
		.from(s.colocaciones)
		.leftJoin(s.trampas, eq(s.trampas.id, s.colocaciones.trampa))
		.where(and(filtro, inArray(s.colocaciones.estado, [...ABIERTAS])))
		.orderBy(desc(s.colocaciones.creado));
	const cerradas = await bd
		.select(columnas)
		.from(s.colocaciones)
		.leftJoin(s.trampas, eq(s.trampas.id, s.colocaciones.trampa))
		.where(and(filtro, notInArray(s.colocaciones.estado, [...ABIERTAS])))
		.orderBy(desc(s.colocaciones.retirada), desc(s.colocaciones.creado))
		.limit(v.historia ?? 500);
	const sustituidas = new Set(
		abiertas.filter(({ c }) => c.estado === 'pendiente' && c.sustituye).map(({ c }) => c.sustituye)
	);
	const filas = [...abiertas, ...cerradas];
	const { validaciones, evidencias } = await registroDeEjemplares(
		bd,
		filas.map(({ c }) => c),
		ahora
	);
	const receptores = await receptoresDeBalizas(
		bd,
		filas.map(({ c }) => c.baliza)
	);
	const catalogo = new Map(honeycosas().map((h) => [h.id, h]));
	return filas.map(({ c, caduca, rotarDias }) => {
		const h = catalogo.get(c.modulo);
		const venc = vencimientos(c, { caduca: caduca ?? null, rotarDias: rotarDias ?? null }, ahora);
		return {
			id: c.id,
			trampa: c.trampa,
			trampaNombre: c.trampaNombre,
			modulo: c.modulo,
			destino: c.destino,
			destinoNombre: c.destinoNombre,
			ejecutor: c.ejecutor,
			ubicacion: c.ubicacion,
			web: c.referencia?.web ?? null,
			plantillaVersion: c.plantillaVersion,
			origenEvidencia: h ? origenEvidencia(h, c.via) : null,
			estado: c.estado,
			etiqueta:
				c.estado === 'pendiente' && c.sustituye
					? ETIQUETA_ROTANDO
					: (ETIQUETA_COLOCACION[c.estado] ?? c.estado),
			motivo: c.motivo,
			sembrada: c.sembrada?.toISOString() ?? null,
			vista: c.vista?.toISOString() ?? null,
			caduca: caduca?.toISOString() ?? null,
			rotarDias: rotarDias ?? null,
			rotarEl: venc.rotarEl?.toISOString() ?? null,
			caducada: venc.caducada,
			rotacionVencida: venc.rotacionVencida,
			sustituye: c.sustituye,
			graciaHasta: c.graciaHasta?.toISOString() ?? null,
			confirmadaPor: c.confirmadaPor,
			rotando: sustituidas.has(c.id),
			retirada: c.retirada?.toISOString() ?? null,
			retiradaPor: c.retiradaPor ? (RETIRADA_POR[c.retiradaPor] ?? c.retiradaPor) : null,
			retiradaCodigo: c.retiradaPor,
			sha256: c.sha256,
			receptor: (c.baliza && receptores.get(c.baliza)) ?? null,
			...idsDeEjemplar(c.baliza, c.sha256),
			validacion: validaciones.get(c.id) ?? null,
			evidencia: evidencias.get(c.id) ?? SIN_EVIDENCIA
		};
	});
}

type FilaColocacionBd = typeof s.colocaciones.$inferSelect;

/*
 * Adónde avisa la baliza de cada token (docs/diseno/receptor-baliza.md, «Varios receptores
 * en un nodo»): el sensor de su receptor, el relé (sin receptor y con URL https: la del
 * receptor de la red es http) o un receptor que ya se retiró.
 */
async function receptoresDeBalizas(bd: Bd, tokens: (string | null)[]) {
	const lista = [...new Set(tokens.filter((t): t is string => !!t))];
	const res = new Map<string, string>();
	if (!lista.length) return res;
	const filas = await bd
		.select({
			token: s.balizas.token,
			receptor: s.balizas.receptor,
			url: s.balizas.url,
			sensor: s.sensores.nombre
		})
		.from(s.balizas)
		.leftJoin(s.trampas, eq(s.trampas.id, s.balizas.receptor))
		.leftJoin(s.sensores, eq(s.sensores.id, s.trampas.sensor))
		.where(inArray(s.balizas.token, lista));
	for (const f of filas)
		res.set(
			f.token,
			f.receptor
				? `Sensor ${f.sensor ?? f.receptor}`
				: f.url.startsWith('https://')
					? 'Relay'
					: 'Removed receiver'
		);
	return res;
}

/* Validación (solo de las abiertas con trampa) y evidencia de cada colocación, en dos consultas. */
async function registroDeEjemplares(bd: Bd, filas: FilaColocacionBd[], ahora: Date) {
	const validaciones = new Map<string, ValidacionColocacion>();
	const evidencias = new Map<string, EvidenciaColocacion>();
	const trampas = [...new Set(filas.map((c) => c.trampa).filter((t): t is string => !!t))];
	if (!trampas.length) return { validaciones, evidencias };

	const canarios = await bd.select().from(s.canario).where(inArray(s.canario.trampa, trampas));
	const porTrampa = new Map(canarios.map((k) => [k.trampa, k]));
	for (const c of filas) {
		const k = c.trampa ? porTrampa.get(c.trampa) : undefined;
		if (!k || !(ABIERTAS as readonly string[]).includes(c.estado)) continue;
		validaciones.set(c.id, {
			resultado: RESULTADO_CANARIO[k.clave] ?? 'error',
			comprobada: k.cuando.toISOString(),
			ultimoOk: k.ultimoOk?.toISOString() ?? null,
			segundos: k.segundos,
			fallosSeguidos: k.fallos
		});
	}

	/* Una consulta con las ventanas de todas: cada señal cuenta en la colocación cuya ventana la contiene. */
	const conVentana = filas.filter((c) => c.trampa && c.sembrada);
	if (!conVentana.length) return { validaciones, evidencias };
	const tramos = sql.join(
		conVentana.map(
			(c) =>
				sql`(${c.id}::text, ${c.trampa}::text, ${c.sembrada!.toISOString()}::timestamptz, ${(c.retirada ?? ahora).toISOString()}::timestamptz)`
		),
		sql`, `
	);
	const filasEv = await bd.execute<{
		id: string;
		senales: number;
		pruebas: number;
		primera: Date | null;
		ultima: Date | null;
		ultimo_evento: string | null;
	}>(sql`
		SELECT v.id,
			count(*) FILTER (WHERE NOT e.prueba)::int AS senales,
			count(*) FILTER (WHERE e.prueba)::int AS pruebas,
			min(a.recibido) FILTER (WHERE NOT e.prueba) AS primera,
			max(a.recibido) FILTER (WHERE NOT e.prueba) AS ultima,
			(array_agg(a.evento ORDER BY a.recibido DESC) FILTER (WHERE NOT e.prueba))[1] AS ultimo_evento
		FROM (VALUES ${tramos}) AS v(id, trampa, desde, hasta)
		JOIN activaciones a ON a.trampa = v.trampa AND a.recibido >= v.desde AND a.recibido <= v.hasta
		JOIN eventos e ON e.id = a.evento
		GROUP BY v.id`);
	for (const r of filasEv)
		evidencias.set(r.id, {
			senales: r.senales,
			pruebas: r.pruebas,
			primera: r.primera ? new Date(r.primera).toISOString() : null,
			ultima: r.ultima ? new Date(r.ultima).toISOString() : null,
			ultimoEvento: r.ultimo_evento
		});
	return { validaciones, evidencias };
}

/* Las trampas con la caducidad pasada, para retirarlas (vigilarColocaciones). */
export async function trampasCaducadas(bd: Bd = db, ahora = new Date()) {
	return bd
		.select({ id: s.trampas.id, ejecutor: s.trampas.ejecutor, colocacion: s.trampas.colocacion })
		.from(s.trampas)
		.where(and(lte(s.trampas.caduca, ahora), ne(s.trampas.colocacion, 'retirando')));
}

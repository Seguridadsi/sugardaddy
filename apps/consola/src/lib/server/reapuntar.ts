// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Cambiar a qué trampa apunta lo sembrado (una credencial cebo que lleva a un
 * RDP, a una Cowrie…), y llevarse a otra todo lo que apunta a una que se va a
 * retirar. Así quitar el RDP expuesto a internet no obliga a retirar a mano
 * cada credencial que apuntaba a él: se pasan al RDP interno y se retira.
 *
 * Por colocar, se vuelven a generar sus pasos con el objetivo nuevo, como al
 * cambiar sus datos. Ya puesta, lo sembrado está en la máquina del cliente con
 * la dirección vieja y no se toca por encima: se pone una gemela con el
 * objetivo nuevo (sus valores al azar, nuevos, para que no choque con lo que
 * hay, como el nombre del .rdp) y la vieja pasa a «retirando» con sus pasos de
 * retirar. Una que se está retirando ya no impide retirar su objetivo
 * (gestion.ts, dependientesDeTrampa): quien la retira ya sabe que se va.
 */
import { and, asc, eq, isNull } from 'drizzle-orm';
import { validarParametros, viaDe, type Honeycosa } from '@sugardaddy/contrato';
import { db } from './db';
import * as s from './db/schema';
import { darDeAlta, regenerarPasos, type FalloAlta } from './alta';
import { trampasAutorizadas } from './catalogo';
import { trampasDelCliente } from './destinos';
import { retirarTrampa } from './gestion';
import { propuestasDeAlta } from './identidad';
import { opcionesDeObjetivo, parametrosConTrampa, type OpcionObjetivo } from './pasos';
import { retirarPorConector } from './conector-ficheros';

type Fila = typeof s.trampas.$inferSelect;

async function fila(id: string): Promise<Fila | undefined> {
	const [t] = await db.select().from(s.trampas).where(eq(s.trampas.id, id));
	return t;
}

async function moduloDe(t: Fila): Promise<Honeycosa | undefined> {
	return (await trampasAutorizadas()).find((h) => h.id === t.modulo);
}

/* El parámetro que apunta a su objetivo de hoy (el primero x-trampa si no lo encuentra). */
function parametroDelObjetivo(h: Honeycosa, t: Fila): string | null {
	const ps = parametrosConTrampa(h);
	return (
		ps.find(({ parametro }) => t.parametros[parametro] === t.senalTrampa)?.parametro ??
		ps[0]?.parametro ??
		null
	);
}

/* Un id libre a partir del de la trampa vieja: «credencial-rdp-dc-2», «-3»… */
async function idLibre(base: string): Promise<string> {
	const raiz = base.replace(/-\d+$/, '');
	const usados = new Set((await db.select({ id: s.trampas.id }).from(s.trampas)).map((x) => x.id));
	for (let n = 2; ; n++) {
		const id = `${raiz}-${n}`.slice(0, 63);
		if (!usados.has(id)) return id;
	}
}

/*
 * A qué otras trampas puede apuntar una sembrada: las del desplegable de su
 * parámetro, sin la suya de hoy. Vacío si no apunta a ninguna o ya se retira.
 */
export async function otrosObjetivos(id: string): Promise<OpcionObjetivo[]> {
	const t = await fila(id);
	if (!t || !t.senalTrampa || t.colocacion === 'retirando' || t.ejecutor !== 'manual@1') return [];
	const h = await moduloDe(t);
	const p = h && parametroDelObjetivo(h, t);
	if (!h || !p) return [];
	return (opcionesDeObjetivo(h, await trampasDelCliente())[p] ?? []).filter(
		(o) => o.id !== t.senalTrampa
	);
}

export type Reapuntada = { id: string; nombre: string; gemela: boolean };

/* Que una trampa sembrada apunte a otra (ver arriba). */
export async function reapuntar(
	quien: string,
	id: string,
	nuevo: string
): Promise<Reapuntada | FalloAlta> {
	const mal = (x: string): FalloAlta => ({ errores: [x], motivos: [] });
	const t = await fila(id);
	if (!t) return mal('That honeypot no longer exists.');
	if (t.ejecutor !== 'manual@1' || !t.senalTrampa)
		return mal('This honeypot does not alert through another honeypot.');
	if (t.colocacion === 'retirando') return mal('It is being removed: finish removing it.');
	if (t.senalTrampa === nuevo) return mal('It already points to that honeypot.');
	const h = await moduloDe(t);
	const p = h && parametroDelObjetivo(h, t);
	if (!h || !p || !viaDe(h, t.via))
		return mal('Its module no longer allows it: remove it and deploy it again.');
	const v = validarParametros(h.parametros, t.parametros);
	const actuales = v.ok ? v.valor : t.parametros;

	if (t.colocacion === 'por-colocar') {
		const r = await regenerarPasos(quien, id, h, {
			nombre: t.nombre,
			parametros: { ...actuales, [p]: nuevo }
		});
		return r === 'generados' ? { id, nombre: t.nombre, gemela: false } : r;
	}

	/* Puesta: una gemela con el objetivo nuevo y valores al azar nuevos; la vieja, a retirar. */
	return ponerGemela(quien, t, h, p, nuevo, actuales);
}

/*
 * La gemela de una credencial ya puesta: otro id, el objetivo que se pida, valores al azar
 * nuevos, la misma política de caducidad y rotación (la gemela empieza su reloj de cero) y la
 * vieja a retirar. La vieja sigue avisando hasta que el cliente confirma que la ha quitado:
 * la señal es su usuario en la trampa de destino y esa fila no se borra antes, así que no hay
 * un tramo ciego mientras se sustituye.
 */
async function ponerGemela(
	quien: string,
	t: Fila,
	h: Honeycosa,
	p: string,
	objetivo: string,
	actuales: Record<string, unknown>
): Promise<Reapuntada | FalloAlta> {
	const props = h.parametros.properties as Record<string, { 'x-aleatorio'?: unknown }>;
	const propuestas = await propuestasDeAlta(h, t.destino ?? '');
	const alAzar = Object.fromEntries(
		Object.entries(propuestas).filter(([k]) => props[k]?.['x-aleatorio'] !== undefined)
	);
	const gemela = await idLibre(t.id);
	const r = await darDeAlta(quien, {
		honeycosa: h,
		id: gemela,
		nombre: t.nombre,
		destino: t.destino ?? '',
		via: t.via,
		parametros: { ...actuales, ...alAzar, [p]: objetivo },
		...(t.plantilla ? { plantilla: t.plantilla } : {})
	});
	if (r !== 'creada' && r !== 'con-pasos') return r;
	const heredado = {
		sustituye: t.id,
		...(t.entorno ? { entorno: t.entorno } : {}),
		...(t.caduca ? { caduca: t.caduca } : {}),
		...(t.rotarDias ? { rotarDias: t.rotarDias } : {})
	};
	await db.update(s.trampas).set(heredado).where(eq(s.trampas.id, gemela));
	const x = await retirarTrampa(quien, t.id);
	if (x === 'retirando-conector') await retirarPorConector(t.id, quien).catch(() => undefined);
	return { id: gemela, nombre: t.nombre, gemela: true };
}

/* «Replaces X» / «Replaced by Y» de la ficha: las dos puntas de una rotación. */
export async function enlacesDeRotacion(id: string, sustituye: string | null) {
	const una = async (cond: ReturnType<typeof eq>) => {
		const [x] = await db
			.select({ id: s.trampas.id, nombre: s.trampas.nombre })
			.from(s.trampas)
			.where(cond)
			.limit(1);
		return x ?? null;
	};
	return {
		sustituye: sustituye ? await una(eq(s.trampas.id, sustituye)) : null,
		sustituidaPor: await una(eq(s.trampas.sustituye, id))
	};
}

/*
 * Rotar a mano una credencial cebo que avisa por otra trampa (D7, sin baliza: su señal no es
 * un token que la consola pueda cambiar). Es la misma gemela de reapuntar, con el mismo
 * objetivo: valores nuevos, pasos para ponerla y pasos para quitar la vieja.
 */
export async function rotarCredencial(quien: string, id: string): Promise<Reapuntada | FalloAlta> {
	const mal = (x: string): FalloAlta => ({ errores: [x], motivos: [] });
	const t = await fila(id);
	if (!t) return mal('That honeypot no longer exists.');
	if (!puedeRotarCredencial(t)) return mal(NO_ROTA_CREDENCIAL);
	const [baliza] = await db
		.select({ token: s.balizas.token })
		.from(s.balizas)
		.where(and(eq(s.balizas.trampa, id), isNull(s.balizas.rotacion)));
	if (baliza) return mal('It has a beacon of its own: use "Rotate now", which mints a new token.');
	const h = await moduloDe(t);
	const p = h && parametroDelObjetivo(h, t);
	if (!h || !p || !viaDe(h, t.via))
		return mal('Its module no longer allows it: remove it and deploy it again.');
	const v = validarParametros(h.parametros, t.parametros);
	if (!v.ok)
		return mal(
			'Its settings do not fit the current version of the module: remove it and deploy it again.'
		);
	return ponerGemela(quien, t, h, p, t.senalTrampa as string, v.valor);
}

const NO_ROTA_CREDENCIAL =
	'Only a deployed credential that alerts through another honeypot can be rotated this way.';

/*
 * Una credencial puesta, a mano, que recibe su señal de otra trampa y no se está retirando.
 * Las que llevan baliza propia rotan con su token (rotacion-manual.ts).
 */
export function puedeRotarCredencial(t: {
	ejecutor: string;
	senalTrampa: string | null;
	colocacion: string;
}): boolean {
	return (
		t.ejecutor === 'manual@1' &&
		!!t.senalTrampa &&
		t.colocacion !== 'por-colocar' &&
		t.colocacion !== 'retirando'
	);
}

/* Lo sembrado que apunta a una trampa y no se está retirando: lo que hay que llevarse. */
export async function queApuntanA(id: string) {
	return db
		.select({ id: s.trampas.id, nombre: s.trampas.nombre, colocacion: s.trampas.colocacion })
		.from(s.trampas)
		.where(eq(s.trampas.senalTrampa, id))
		.orderBy(asc(s.trampas.nombre))
		.then((f) => f.filter((x) => x.colocacion !== 'retirando'));
}

/*
 * A qué trampa se puede llevar todo lo que apunta a esta: las que valen para
 * todas ellas a la vez (del mismo tipo), las internas primero.
 */
export async function adondeMover(id: string): Promise<OpcionObjetivo[]> {
	const deps = await queApuntanA(id);
	if (!deps.length) return [];
	const listas = await Promise.all(deps.map((d) => otrosObjetivos(d.id)));
	const [primera, ...resto] = listas;
	return (primera ?? []).filter(
		(o) => o.motivo === null && o.id !== id && resto.every((l) => l.some((x) => x.id === o.id))
	);
}

/* Llevar a «nuevo» todo lo que apunta a «id». Para en el primer fallo y lo dice. */
export async function moverDependientes(
	quien: string,
	id: string,
	nuevo: string
): Promise<{ movidas: Reapuntada[]; fallo?: string }> {
	const movidas: Reapuntada[] = [];
	for (const d of await queApuntanA(id)) {
		const r = await reapuntar(quien, d.id, nuevo);
		if ('errores' in r)
			return {
				movidas,
				fallo: `"${d.nombre}": ${[...r.errores, ...r.motivos.map((m) => m.texto)].join(' ')}`
			};
		movidas.push(r);
	}
	return { movidas };
}

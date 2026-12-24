// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Repetidos de la cuarentena que la 0077 no reclasificó. KEBAPS (0.33.7): 2 en
 * sensor-1 y 1.015 en sensor-2, todos de antes de la 0.33.3, que dejaban los dos
 * sensores «degraded» para siempre. Unos no se leían como JSON en Postgres (un
 * \u0000, o la máscara por texto de antes, que con una contraseña que empezaba por
 * «\» dejaba «"\***xy"»); los demás, por cómo comparaba la 0077 dentro de jsonb.
 *
 * Se comparan por texto con el evento guardado del mismo id y sensor: sin
 * hashAnterior, y cada campo de credencial, en orden, igual al guardado o a su
 * máscara (la de ahora, la de antes por texto, o «[encrypted]» si no era texto).
 * Cualquier otra diferencia sigue contando. Solo cambia la clase, nada se borra.
 * Una vez al arrancar: si no queda ninguno, no hace nada.
 */
import { and, eq, inArray } from 'drizzle-orm';
import { db, schema as s } from './db';
import { CAMPOS_CREDENCIAL, OCULTO, mascara } from './credenciales-protegidas';
import { MOTIVO_DUPLICADO, MOTIVO_REPETIDO } from './sensor';

const NOMBRES = CAMPOS_CREDENCIAL.filter((k) => /^[A-Za-z0-9_-]+$/.test(k)).join('|');

/* El valor de un campo de credencial: texto, o lo que en el otro lado va como «[encrypted]». */
const VALOR = new RegExp(
	`("(?:${NOMBRES})"\\s*:\\s*)("(?:[^"\\\\]|\\\\.)*"|\\[[^\\[\\]]*\\]|\\{[^{}]*\\}|-?\\d[\\d.eE+-]*|true|false|null)`,
	'g'
);
const CADENA = /"hashAnterior"\s*:\s*(?:"[^"]*"|null)/g;
const ID =
	/"id"\s*:\s*"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"/;

/* Sin hashAnterior, con «·» en el sitio de cada credencial, y esas credenciales en orden. */
export function partes(t: string): { resto: string; valores: string[] } {
	const valores: string[] = [];
	const resto = t
		.replace(/[\u0000\uFFFD]/g, '')
		.replace(CADENA, '')
		.replace(VALOR, (_t, pre: string, v: string) => {
			valores.push(v);
			return `${pre}·`;
		});
	return { resto, valores };
}

/* El valor de la cuarentena (q) es el guardado (e) o una de sus máscaras. */
function tapa(q: string, e: string): boolean {
	if (q === e || q === JSON.stringify(OCULTO)) return true;
	if (!e.startsWith('"')) return false;
	try {
		if (q === JSON.stringify(mascara(JSON.parse(e) as string))) return true;
	} catch {
		/* un texto mal escrito: solo la máscara de antes */
	}
	return q === `"${mascara(e.slice(1, -1))}"`;
}

export function mismoEvento(cuarentena: string, guardado: string): boolean {
	const q = partes(cuarentena);
	const e = partes(guardado);
	return (
		q.resto === e.resto &&
		q.valores.length === e.valores.length &&
		q.valores.every((v, i) => tapa(v, e.valores[i]))
	);
}

/* El id del evento: el primer «id» de la línea, que va antes que el de la trampa. */
export function idDeLinea(t: string): string | null {
	return t.match(ID)?.[1]?.toLowerCase() ?? null;
}

export async function reclasificarRepetidosRotos(): Promise<number> {
	const filas = await db
		.select({ id: s.cuarentena.id, sensor: s.cuarentena.sensor, linea: s.cuarentena.linea })
		.from(s.cuarentena)
		.where(and(eq(s.cuarentena.motivo, MOTIVO_REPETIDO), eq(s.cuarentena.duplicado, false)));
	const filasConId = filas
		.map((f) => ({ ...f, evento: idDeLinea(f.linea) }))
		.filter((f): f is typeof f & { evento: string } => !!f.evento);
	let hechas = 0;
	for (let i = 0; i < filasConId.length; i += 500) {
		const tanda = filasConId.slice(i, i + 500);
		const eventos = await db
			.select({ id: s.eventos.id, sensor: s.eventos.sensor, linea: s.eventos.linea })
			.from(s.eventos)
			.where(inArray(s.eventos.id, [...new Set(tanda.map((f) => f.evento))]));
		const por = new Map(eventos.map((e) => [`${e.sensor}|${e.id}`, e.linea]));
		const iguales = tanda
			.filter((f) => {
				const e = por.get(`${f.sensor}|${f.evento}`);
				return e !== undefined && mismoEvento(f.linea, e);
			})
			.map((f) => f.id);
		if (!iguales.length) continue;
		await db
			.update(s.cuarentena)
			.set({ duplicado: true, motivo: MOTIVO_DUPLICADO })
			.where(inArray(s.cuarentena.id, iguales));
		hechas += iguales.length;
	}
	return hechas;
}

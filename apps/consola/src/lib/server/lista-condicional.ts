// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La lista global con respuesta condicional. La central responde a /api/nodo/lista con un ETag
 * y contesta 304 a quien le manda el de la última que aplicó, sin lista ni firma que verificar
 * ni indicadores que repartir: con miles de nodos sondeando, casi todas las vueltas son un 304.
 *
 * El ETag solo se guarda de una lista APLICADA con éxito, y solo vale mientras:
 *   - la lista guardada no esté cerca de caducar (la central firma otra cada 30 minutos; si no
 *     llega, el nodo no se queda mirando una a punto de vencer);
 *   - nada espere el tope diario (lista-comun-frenos.ts): lo que espera solo entra al día
 *     siguiente si la lista se vuelve a aplicar, y un 304 no la aplica.
 * Una central anterior, sin ETag, sigue funcionando: no se guarda nada y se manda la lista entera.
 */
import { eq } from 'drizzle-orm';
import { huella, type ListaFirmada } from '@sugardaddy/canal';
import { db, schema as s } from './db';
import { aplicarLista, listaComunEnEspera } from './inteligencia';
import { limpiarEtag } from './lista-condicional-puro';

const CLAVE = 'lista-comun-etag';

/* Con menos vida que esto a la lista guardada, no se pregunta: se pide entera. */
export const MARGEN_CADUCIDAD_MS = 60 * 60_000;

type Guardado = { etag: string; caduca: string; ambito?: string };

/*
 * De qué panel y de qué nodo es el ETag guardado: huellas de las claves del panel y nombre del
 * nodo. Si el nodo cambia de panel o se vuelve a dar de alta, un 304 de otro panel no puede dar
 * por buena una lista que firmó el anterior.
 */
const ambitoDe = (claves: string | readonly string[], nodo: string) =>
	`${([] as string[]).concat(claves).map(huella).sort().join(',')}|${nodo}`;

/* La caducidad de la lista firmada, o null si el texto no se lee. */
function caducidadDe(f: ListaFirmada): string | null {
	try {
		const t = Date.parse((JSON.parse(f.lista) as { caduca?: unknown })?.caduca as string);
		return Number.isFinite(t) ? new Date(t).toISOString() : null;
	} catch {
		return null;
	}
}

async function guardado(): Promise<Guardado | null> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	const v = f?.valor as Partial<Guardado> | undefined;
	return v && typeof v.etag === 'string' && typeof v.caduca === 'string'
		? {
				etag: v.etag,
				caduca: v.caduca,
				ambito: typeof v.ambito === 'string' ? v.ambito : undefined
			}
		: null;
}

export async function olvidarEtagLista() {
	await db.delete(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
}

async function guardarEtagLista(etag: string, caduca: string, ambito: string) {
	const valor: Guardado = { etag, caduca, ambito };
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
}

/* El ETag que se manda en If-None-Match, o null si no toca preguntar. */
export async function etagParaEnviar(ahora = new Date(), ambito?: string): Promise<string | null> {
	const g = await guardado();
	if (!g) return null;
	/* Sin ámbito conocido (o de otro panel/nodo) no se pregunta: se pide entera. */
	if (ambito !== undefined && g.ambito !== ambito) return null;
	const hasta = Date.parse(g.caduca);
	if (!Number.isFinite(hasta) || hasta - ahora.getTime() < MARGEN_CADUCIDAD_MS) return null;
	return g.etag;
}

/*
 * Pide la lista global y la aplica. `pedir` hace la llamada firmada con las cabeceras que se le
 * den. Devuelve 'sin-cambios' (304), 'aplicada' o lanza como antes si la central falla o la
 * lista no vale.
 */
export async function recibirListaGlobal(
	pedir: (cabeceras: Record<string, string>) => Promise<Response>,
	clavesPanel: string | readonly string[],
	nodo: string,
	ahora: Date,
	alLegado?: () => Promise<void>
): Promise<'sin-cambios' | 'aplicada'> {
	const ambito = ambitoDe(clavesPanel, nodo);
	const tengo = await etagParaEnviar(ahora, ambito);
	const r = await pedir(tengo ? { 'if-none-match': `"${tengo}"` } : {});
	/* 304 trae r.ok en false: es un éxito, la que ya se aplicó sigue valiendo. */
	if (tengo && r.status === 304) return 'sin-cambios';
	if (!r.ok) throw new Error(`Central did not deliver the global list: ${r.status}`);
	const etag = limpiarEtag(r.headers.get('etag'));
	let f: ListaFirmada;
	try {
		f = await r.json();
	} catch {
		await olvidarEtagLista();
		throw new Error('Central sent a global list that is not readable');
	}
	/* `{ sinCambios }` solo contesta a un ETag en el cuerpo, que este nodo no manda; por si acaso. */
	if (tengo && (f as { sinCambios?: unknown } | null)?.sinCambios === true) return 'sin-cambios';
	const bien = await aplicarLista(clavesPanel, f, nodo, ahora, alLegado);
	const caduca = bien ? caducidadDe(f) : null;
	if (bien && etag && caduca && !(await listaComunEnEspera(1)).total)
		await guardarEtagLista(etag, caduca, ambito);
	else await olvidarEtagLista();
	return 'aplicada';
}

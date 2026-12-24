// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que los ficheros cebo que se dejan en equipos reales llevan de las trampas
 * de contenedor del nodo (variables de contexto marca, acceso, migas,
 * mundo.equipos y mundo.dominio de los pasos manual@1; manual.ts,
 * valoresDeContexto): un secreto marcado, un acceso con la forma del portal de
 * agentes y la lista de equipos del mundo común (mundo.ts) con un acceso Tmp-
 * cada uno (migas.ts, el mismo uso que accesoMiga de las trampas). Quien lo
 * encuentra en un fichero y lo usa en otra trampa deja el secreto marcado en su
 * evento, y la consola dice qué fichero cebo (trampa) lo dio y a quién
 * (marca-secretos-nodo.ts).
 *
 * El visitante de la marca es el destino donde se deja el fichero
 * («destino:<id>»): el fichero no sabe quién lo leerá, pero sí dónde estaba.
 * Puro: sin base ni red.
 */
import { claveDeTrampa, marcar } from './marca-secretos';
import { direccionConPuerto, type Miga } from './migas';
import { construirMundo, type Equipo } from './mundo';

export type ContextoCebo = {
	/* Sin clave del nodo no se marca: renderizar los deriva de los ids. */
	marca?: string;
	acceso?: string;
	/* «nombre (ip:puerto): user U, Tmp-…; …», vacío sin trampas o sin clave del nodo. */
	migas: string;
	mundo: { equipos: string; dominio: string };
};

/* El uso de una miga: el mismo que accesoMiga de las trampas (migas_nodo.go). */
export function usoDeMiga(modulo: string, direccion: string, puerto: number): string {
	return `miga\0${modulo}\0${direccionConPuerto(direccion, puerto)}`;
}

/*
 * Sin clave del nodo, un fichero cebo que lleva marca, acceso o migas no se genera:
 * renderizar los derivaría de los ids de la trampa y el destino, que no son secretos.
 */
export function ceboSinClave(variables: string[], claveNodo: Buffer | null): boolean {
	return !claveNodo && variables.some((v) => ['marca', 'acceso', 'migas'].includes(v));
}

export function contextoDeCebo(o: {
	trampa: string;
	destino: string;
	/* La clave de marcado del nodo (marca-secretos-nodo.ts); null si el nodo no tiene. */
	claveNodo: Buffer | null;
	dominio: string | null;
	semilla: string;
	migas: (Miga & { id: string })[];
	trampas?: Map<string, { modulo: string; parametros: Record<string, unknown> }>;
}): ContextoCebo {
	const visitante = `destino:${o.destino}`;
	const k = o.claveNodo ? claveDeTrampa(o.claveNodo, o.trampa) : null;
	const mundo = construirMundo({
		propia: o.trampa,
		dominio: o.dominio,
		semilla: o.semilla,
		/* Un fichero se deja dentro de la red del cliente: lleva el dominio de la empresa. */
		perimetro: false,
		migas: o.migas,
		trampas: o.trampas
	});
	const modulos = new Map(
		o.migas.map((m) => [direccionConPuerto(m.direccion, m.puerto), m.modulo] as const)
	);
	const lugar = (e: Equipo) => direccionConPuerto(e.direccion, e.puerto);
	const equipos = mundo.equipos
		.map((e) => `${e.nombre} (${lugar(e)}, ${e.clase}): user ${e.usuario}, password ${e.clave}`)
		.join('; ');
	/* Sin clave del nodo no hay Tmp-: derivarlo de ids públicos lo haría adivinable (#153). */
	const migas = k
		? mundo.equipos
				.map((e) => {
					const uso = usoDeMiga(modulos.get(lugar(e)) ?? e.clase, e.direccion, e.puerto);
					return `${e.nombre} (${lugar(e)}): user ${e.usuario}, Tmp-${marcar(k, visitante, uso)}`;
				})
				.join('; ')
		: '';
	return {
		...(k
			? { marca: marcar(k, visitante, 'fichero'), acceso: `engk_${marcar(k, visitante, 'acceso')}` }
			: {}),
		migas,
		mundo: { equipos, dominio: mundo.dominio }
	};
}

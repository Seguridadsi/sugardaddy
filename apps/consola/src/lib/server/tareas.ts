// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las tareas en segundo plano de la consola (hooks.server.ts) y cómo van
 * (docs/diseno/salud.md, «Procesos»): cuándo empezó y acabó bien cada una por
 * última vez y cuántas veces seguidas ha fallado. En memoria: si la consola
 * entera se cae, no hay nadie aquí que lo cuente, y lo dice el panel (el nodo
 * deja de latir).
 *
 * De aquí salen dos avisos de salud (salidas/salud.ts):
 *   - una tarea que ha fallado 3 veces seguidas;
 *   - una tarea que lleva en marcha más de su plazo sin acabar (colgada):
 *     3 veces su intervalo, y nunca menos de media hora.
 *
 * Una tarea que no falla pero tampoco vuelve (su setInterval se ha perdido) no
 * se ve aquí: el intervalo es del propio proceso y vive lo que vive él.
 */

const MINUTO = 60_000;
export const FALLOS_TAREA = 3;
const COLGADA_MINIMA = 30 * MINUTO;

/* Lo que se le dice al cliente de cada tarea: qué deja de hacer la consola si no va. */
const QUE_HACE: Record<string, string> = {
	conservacion: 'delete events and audit entries past their retention period',
	actualizaciones: 'check for new versions and renew its registration',
	compartir: 'share the addresses of AI attack agents with SeguridadSI',
	webhook: 'send new events to the event webhook',
	informe: 'send the monthly report by email',
	captura: 'clean up captured files of expired events',
	defender: 'hunt in Defender XDR for the IPs that touched honeypots',
	'reclasificar-quien': 'name the AI attack agents in stored events after a signature update',
	respuesta: 'undo responses whose period has expired (blocked IPs)',
	permisos: 'review the excess permissions of each connector',
	incidentes: 'group incident updates and close inactive incidents',
	'incidentes-resumen': 'bring incident summaries up to date with their latest events',
	colocaciones: 'place, rotate and remove decoys through connectors',
	pentest: 'open and close pentest windows',
	validacion: 'end adversary simulations and read their evidence from Sentinel and Defender',
	resumen: 'send the weekly summary',
	mantenimiento: 'open and close maintenance windows',
	soporte: 'close support access when it expires',
	accesos: 'disable accounts that have not signed in within their period',
	partner: 'keep the partner honeypots of this node up to date',
	canario: 'check on its own that each honeypot detects (canary)'
};

export type EstadoTarea = {
	nombre: string;
	cadaMs: number;
	/* Cuántas vueltas hay en marcha ahora, y desde cuándo la más vieja. */
	enCurso: number;
	desde: number | null;
	ultimoOk: number | null;
	ultimoFallo: number | null;
	fallos: number;
	/* El mensaje del último fallo, recortado: solo para la pantalla del nodo. */
	error: string | null;
};

const tareas = new Map<string, EstadoTarea>();

function de(nombre: string, cadaMs: number): EstadoTarea {
	let t = tareas.get(nombre);
	if (!t) {
		t = {
			nombre,
			cadaMs,
			enCurso: 0,
			desde: null,
			ultimoOk: null,
			ultimoFallo: null,
			fallos: 0,
			error: null
		};
		tareas.set(nombre, t);
	}
	t.cadaMs = cadaMs;
	return t;
}

/*
 * Envuelve una tarea: lo que devuelve se llama como siempre (setInterval,
 * setTimeout), nunca lanza y apunta cómo ha ido. El fallo se escribe en el
 * registro con el nombre de la tarea, como antes.
 */
export function tarea(
	nombre: string,
	cadaMs: number,
	f: () => unknown | Promise<unknown>,
	reloj: () => number = Date.now
): () => void {
	de(nombre, cadaMs);
	return () => {
		const t = de(nombre, cadaMs);
		const inicio = reloj();
		t.enCurso++;
		if (t.desde === null) t.desde = inicio;
		void (async () => f())()
			.then(
				() => {
					t.ultimoOk = reloj();
					t.fallos = 0;
					t.error = null;
				},
				(e: unknown) => {
					t.ultimoFallo = reloj();
					t.fallos++;
					t.error = (e instanceof Error ? e.message : String(e)).slice(0, 300);
					console.error(`[${nombre}]`, e);
				}
			)
			.finally(() => {
				t.enCurso = Math.max(0, t.enCurso - 1);
				/* Con otras vueltas aún en marcha no se sabe cuándo empezó la más vieja: la de ahora. */
				t.desde = t.enCurso > 0 ? inicio : null;
			});
	};
}

/* Cómo van todas, por nombre (para la pestaña «Health»). */
export function estadoTareas(): EstadoTarea[] {
	return [...tareas.values()]
		.map((t) => ({ ...t }))
		.toSorted((a, b) => a.nombre.localeCompare(b.nombre));
}

export const queHace = (nombre: string) => QUE_HACE[nombre] ?? nombre;

export type ProblemaTarea = {
	clave: string;
	codigo: 'salud.tarea-fallando' | 'salud.tarea-colgada';
	sobre: { tipo: 'nodo'; id: string; nombre: string };
	severidad: 'media';
	titulo: string;
	texto: string;
};

/* Los problemas de las tareas de ahora, puros. */
export function problemasDeTareas(lista: EstadoTarea[], ahora: number): ProblemaTarea[] {
	const r: ProblemaTarea[] = [];
	for (const t of lista) {
		const sobre = { tipo: 'nodo' as const, id: `tarea:${t.nombre}`, nombre: t.nombre };
		const plazo = Math.max(COLGADA_MINIMA, 3 * t.cadaMs);
		if (t.desde !== null && ahora - t.desde >= plazo)
			r.push({
				clave: `tarea:${t.nombre}`,
				codigo: 'salud.tarea-colgada',
				sobre,
				severidad: 'media',
				titulo: `A console task has been stuck for ${Math.round((ahora - t.desde) / MINUTO)} minutes`,
				texto: `The console cannot ${queHace(t.nombre)}: the task started and has not finished. Restart the console container; if it happens again, look at its log.`
			});
		else if (t.fallos >= FALLOS_TAREA)
			r.push({
				clave: `tarea:${t.nombre}`,
				codigo: 'salud.tarea-fallando',
				sobre,
				severidad: 'media',
				titulo: `A console task has failed ${t.fallos} times in a row`,
				texto: `The console cannot ${queHace(t.nombre)}. Look at the log of the console container for the error.`
			});
	}
	return r;
}

/* Lo que se dice al acabar el problema. */
export function resueltoTarea(clave: string) {
	const nombre = clave.slice('tarea:'.length);
	return {
		titulo: 'A console task is working again',
		texto: `The console can ${queHace(nombre)} again.`
	};
}

/* Las tareas que se conocen, para saber qué claves pueden cerrarse con su aviso. */
export const nombresDeTareas = () => [...tareas.keys()];

/* Para las pruebas. */
export function olvidarTareas() {
	tareas.clear();
}

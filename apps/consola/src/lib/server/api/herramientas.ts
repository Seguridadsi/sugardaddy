// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las herramientas del MCP de control y a cuáles puede llegar un token.
 *
 * El alcance (tokens.ts: read, propose, write, test, deploy) dice qué bloque de herramientas
 * tiene un token. Encima, un token puede llevar su lista de herramientas
 * (columna tokens_api.herramientas): entonces solo esas, para dar a cada
 * cliente o agente lo mínimo (uno que solo resume alertas no necesita
 * draft_deployment). Nula: todas las de su alcance, como antes de la 0084.
 *
 * La lista vale igual por las dos puertas: el MCP no registra las que faltan
 * (tools/list no las enseña y llamarlas da «tool not found»), y cada ruta de
 * /api/v1 cuenta como su herramienta (RUTAS): un token de solo list_alerts
 * no lee /api/v1/sensors. El índice /api/v1 vale siempre: sirve para probar
 * el token y dice qué puede.
 *
 * Aparte de mcp.ts para que tokens.ts y la página de ajustes la usen sin
 * cargar el SDK del MCP.
 */
import type { Alcance } from './tokens';

export const HERRAMIENTAS_LEER = [
	'list_sensors',
	'sensor_health',
	'list_artifacts',
	'list_placements',
	'list_events',
	'event_stats',
	'lookup_ip',
	'get_decoy',
	'list_targets',
	'list_catalog',
	'coverage_report',
	'validate_coverage',
	'propose_artifact',
	'draft_deployment'
] as const;
/* Solo con el alcance «propose». */
export const HERRAMIENTAS_PROPONER = ['request_approval'] as const;
/* Solo con el alcance «write». */
export const HERRAMIENTAS_ESCRIBIR = ['triage_event'] as const;
/*
 * Solo con el alcance «test» (Kino, 2026-12-20), y también con «write», que ya
 * la daba antes de que existiera «test» y no se quita para no romper tokens:
 * probar una trampa con un toque inocuo, sin poder cerrar alertas ni triar.
 */
export const HERRAMIENTAS_PROBAR = [] as const;
/*
 * También con «write», pero solo por la API, nunca por el MCP: el script de
 * colocar de un cebo lleva su baliza entera, y un agente no debe tenerla (lo
 * usa la GitHub Action que lo pone en un repositorio, herramientas/accion-canario).
 */
export const HERRAMIENTAS_SOLO_API = [] as const;
/* Solo con el alcance «deploy»: despliega sin aprobación (desplegar.ts). */
export const HERRAMIENTAS_DESPLEGAR = ['deploy_decoys'] as const;

export const TODAS = [
	...HERRAMIENTAS_LEER,
	...HERRAMIENTAS_PROPONER,
	...HERRAMIENTAS_ESCRIBIR,
	...HERRAMIENTAS_PROBAR,
	...HERRAMIENTAS_SOLO_API,
	...HERRAMIENTAS_DESPLEGAR
] as const;
export type Herramienta = (typeof TODAS)[number];
export const esHerramienta = (x: unknown): x is Herramienta =>
	typeof x === 'string' && (TODAS as readonly string[]).includes(x);

/* Las que da cada alcance. */
export const POR_ALCANCE: Record<Alcance, readonly Herramienta[]> = {
	read: HERRAMIENTAS_LEER,
	propose: HERRAMIENTAS_PROPONER,
	write: [...HERRAMIENTAS_ESCRIBIR, ...HERRAMIENTAS_PROBAR, ...HERRAMIENTAS_SOLO_API],
	test: HERRAMIENTAS_PROBAR,
	deploy: HERRAMIENTAS_DESPLEGAR
};

/* Los alcances que dan una herramienta (para decir cuál falta). */
export const alcancesDe = (h: Herramienta): Alcance[] =>
	(Object.keys(POR_ALCANCE) as Alcance[]).filter((a) => POR_ALCANCE[a].includes(h));

export const deAlcance = (alcance: readonly string[]): Herramienta[] =>
	TODAS.filter((h) =>
		(Object.keys(POR_ALCANCE) as Alcance[]).some(
			(a) => alcance.includes(a) && POR_ALCANCE[a].includes(h)
		)
	);

/* Lo que se enseña en la consola al elegirlas (en inglés: lo ve el cliente). */
export const DESCRIPCION: Record<Herramienta, string> = {
	list_sensors: 'List sensors and their status',
	sensor_health: 'Health of one sensor',
	list_artifacts: 'List decoys',
	list_placements: 'List placements of bait files and credentials',
	list_events: 'List events (event contract v1)',
	event_stats: 'Event statistics: by day, severity, type, ATT&CK technique, decoy and source',
	lookup_ip: 'Everything known about an IP address',
	get_decoy: 'One decoy: status, method, ports and activity',
	list_targets: 'List targets (where decoys can go)',
	list_catalog: 'The decoy catalog, with what each one detects and whether it can be deployed',
	coverage_report: 'Coverage report',
	validate_coverage: 'Compare coverage with what attackers touched',
	propose_artifact: 'Propose decoys from the catalog',
	draft_deployment: 'Build and validate a deployment draft',
	request_approval: 'File a deployment request for approval',
	triage_event: 'Triage an event',
	deploy_decoys: 'Deploy decoys directly, without approval'
};

/*
 * La herramienta que equivale a cada ruta de /api/v1 (sin el prefijo). Una ruta
 * que no está aquí y no es el índice se rechaza a un token con lista: falla
 * cerrado si alguien añade una ruta y se olvida de esto (lo avisa su prueba).
 */
const RUTAS: [RegExp, Herramienta][] = [
	[/^\/sensors$/, 'list_sensors'],
	[/^\/sensors\/[^/]+$/, 'sensor_health'],
	[/^\/deployments$/, 'deploy_decoys'],
	[/^\/deployments\/validate$/, 'draft_deployment'],
	[/^\/decoys$/, 'list_artifacts'],
	[/^\/decoys\/[^/]+$/, 'get_decoy'],
	[/^\/stats$/, 'event_stats'],
	[/^\/ips\/[^/]+$/, 'lookup_ip'],
	[/^\/targets$/, 'list_targets'],
	[/^\/catalog$/, 'list_catalog'],
	[/^\/placements$/, 'list_placements'],
	[/^\/events$/, 'list_events'],
	[/^\/events\/[^/]+$/, 'list_events'],
	[/^\/events\/[^/]+\/triage$/, 'triage_event'],
	[/^\/coverage$/, 'coverage_report']
];
const PREFIJO_API = '/api/v1';

/* La herramienta de una ruta; 'indice' para /api/v1; null si no se sabe. */
export function herramientaDeRuta(ruta: string): Herramienta | 'indice' | null {
	if (!ruta.startsWith(PREFIJO_API)) return null;
	const resto = ruta.slice(PREFIJO_API.length).replace(/\/+$/, '');
	if (resto === '') return 'indice';
	return RUTAS.find(([re]) => re.test(resto))?.[1] ?? null;
}

/* Lo que puede usar un token: las de su alcance y, si lleva lista, solo las de la lista. */
export function permitidas(t: {
	alcance: readonly string[];
	herramientas?: readonly string[] | null;
}): Herramienta[] {
	const d = deAlcance(t.alcance);
	return t.herramientas ? d.filter((h) => t.herramientas!.includes(h)) : d;
}

export const permite = (
	t: { alcance: readonly string[]; herramientas?: readonly string[] | null },
	h: Herramienta
) => permitidas(t).includes(h);

/*
 * La lista que pide quien crea el token, validada contra su alcance. Sin lista
 * (null) o con todas: null, todas las de su alcance y las que se le añadan
 * después. Una lista vacía es un error: un token que no puede nada no sirve.
 */
export function leerHerramientas(
	pedidas: readonly string[] | null,
	alcance: readonly string[]
): { ok: true; herramientas: Herramienta[] | null } | { ok: false; error: string } {
	if (pedidas === null) return { ok: true, herramientas: null };
	const unicas = [...new Set(pedidas)];
	if (!unicas.length)
		return { ok: false, error: 'Choose at least one tool, or do not limit them.' };
	const d = deAlcance(alcance);
	for (const h of unicas) {
		if (!esHerramienta(h)) return { ok: false, error: `Unknown tool "${h.slice(0, 40)}".` };
		if (!d.includes(h))
			return { ok: false, error: `The tool ${h} needs a scope this token does not have.` };
	}
	if (d.every((h) => unicas.includes(h))) return { ok: true, herramientas: null };
	return { ok: true, herramientas: TODAS.filter((h) => unicas.includes(h)) };
}

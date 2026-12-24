// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La película del ataque (dejar actuar, idea 6; docs/diseno/artexpot-nebusec.md):
 * lo que hizo una dirección contado como una historia y no como una lista de
 * eventos. Cada evento cae en una fase de MITRE ATT&CK (reconocimiento, acceso,
 * ejecución, escalada, movimiento lateral, recogida, exfiltración, impacto…), los
 * seguidos de la misma fase se juntan en una escena, y de todo sale un resumen en
 * lenguaje llano: cómo entró, hasta dónde llegó, qué se llevó y adónde, y si
 * preparó un ransomware.
 *
 * Puro (sin base): lo usa la ficha de la IP y sus pruebas.
 */
import { quienEs, type Quien } from './quien-es';

export type IdFase =
	| 'recon'
	| 'credenciales'
	| 'acceso'
	| 'ejecucion'
	| 'descubrimiento'
	| 'persistencia'
	| 'escalada'
	| 'evasion'
	| 'lateral'
	| 'recogida'
	| 'control'
	| 'exfiltracion'
	| 'impacto';

export type Fase = { id: IdFase; nombre: string; tactica: string };

/* En el orden de una intrusión: la última alcanzada dice hasta dónde llegó. */
export const FASES: readonly Fase[] = [
	{ id: 'recon', nombre: 'Reconnaissance', tactica: 'TA0043' },
	{ id: 'credenciales', nombre: 'Credential access', tactica: 'TA0006' },
	{ id: 'acceso', nombre: 'Initial access', tactica: 'TA0001' },
	{ id: 'ejecucion', nombre: 'Execution', tactica: 'TA0002' },
	{ id: 'descubrimiento', nombre: 'Discovery', tactica: 'TA0007' },
	{ id: 'persistencia', nombre: 'Persistence', tactica: 'TA0003' },
	{ id: 'escalada', nombre: 'Privilege escalation', tactica: 'TA0004' },
	{ id: 'evasion', nombre: 'Defense evasion', tactica: 'TA0005' },
	{ id: 'lateral', nombre: 'Lateral movement', tactica: 'TA0008' },
	{ id: 'recogida', nombre: 'Collection', tactica: 'TA0009' },
	{ id: 'control', nombre: 'Command and control', tactica: 'TA0011' },
	{ id: 'exfiltracion', nombre: 'Exfiltration', tactica: 'TA0010' },
	{ id: 'impacto', nombre: 'Impact', tactica: 'TA0040' }
];
const ORDEN = new Map(FASES.map((f, i) => [f.id, i]));
const FASE = new Map(FASES.map((f) => [f.id, f]));

/* Lo que hace falta de cada evento (el Evento de la consola con su alerta). */
export type EventoPelicula = {
	cuando: string;
	trampa: { id: string; modulo: string };
	accion: string;
	severidad: string;
	detalle?: Record<string, unknown>;
	alerta?: string | null;
};

export type Escena = {
	fase: Fase;
	desde: string;
	hasta: string;
	n: number;
	trampas: string[];
	ejemplos: string[];
};

export type Pelicula = {
	escenas: Escena[];
	alcanzadas: IdFase[];
	hastaDonde: Fase | null;
	resumen: string[];
	destinos: string[];
	quien: Quien | null;
	/* Hasta qué paso de la cadena llegó (trampas abiertas con lo que dejaron ver otras); 0 si ninguno. */
	cadena: number;
	/* Los secretos marcados que usó (marca-secretos-nodo.ts): de qué trampa salió cada uno y a quién se dio. */
	secretos: string[];
};

/* El principio de la alerta de un secreto marcado (alertaMarca en marca-secretos-nodo.ts). */
export const PREFIJO_SECRETO = 'Used a bait secret handed out by the decoy';

const MAX_ESCENAS = 60;
/* Si varios eventos dicen quién es, el que más dice. */
const PESO_QUIEN: Record<Quien['clase'], number> = {
	ia: 5,
	ataque: 4,
	persona: 3,
	barrido: 2,
	programa: 1,
	navegador: 0
};
const MAX_EJEMPLOS = 3;

const texto = (v: unknown) => (typeof v === 'string' ? v : '');

/* Los tipos de orden de la shell simulada de la web (shell.go) y su fase. */
const TIPOS_SHELL: Record<string, IdFase> = {
	probe: 'ejecucion',
	discovery: 'descubrimiento',
	'file-write': 'ejecucion',
	execution: 'ejecucion',
	'privilege-escalation': 'escalada',
	'credential-access': 'credenciales',
	'anti-forensics': 'evasion',
	exfiltration: 'exfiltracion',
	'credential-use': 'lateral',
	persistence: 'persistencia',
	download: 'control',
	'webshell-planted': 'persistencia',
	'reverse-shell': 'control'
};

/* Los eventos de la joya (dejar actuar, idea 5): cualquier `<trampa>.joya` (Cowrie,
   la web vulnerable, WebDAV, el NAS…). Así una trampa nueva con joya no se olvida aquí. */
const esEventoJoya = (id: string) => id.endsWith('.joya');

/* La fase de un evento, o null si no cuenta (cierres, avisos del registro…). */
export function faseDe(ev: EventoPelicula): IdFase | null {
	const e = { ...ev, detalle: ev.detalle ?? {} };
	const id = texto(e.detalle.eventid);
	const resultado = texto(e.detalle.resultado);
	if (e.alerta?.startsWith('Chain step ') || e.alerta?.startsWith(PREFIJO_SECRETO))
		return 'lateral';
	if (esEventoJoya(id))
		return resultado === 'ransomware'
			? 'impacto'
			: resultado === 'exfiltration'
				? 'exfiltracion'
				: 'recogida';
	if (id === 'cowrie.sugardaddy.escalada') return 'escalada';
	if (id.endsWith('.shell')) return TIPOS_SHELL[resultado] ?? 'ejecucion';
	if (id.endsWith('.configuracion')) return 'credenciales';
	if (id.endsWith('.explotacion')) return 'acceso';
	if (id === 'cowrie.login.success') return 'acceso';
	if (id === 'cowrie.session.file_download' || id === 'cowrie.session.file_upload')
		return 'control';
	if (id.startsWith('cowrie.direct-tcpip')) return 'control';
	if (/\.log\.|\.sugardaddy\.log_|\.session\.closed$|\.client\./.test(id)) return null;
	switch (e.accion) {
		case 'autenticacion':
			return 'credenciales';
		case 'comando':
			return 'ejecucion';
		case 'descarga':
			return 'recogida';
		case 'escritura':
			return 'control';
		case 'conexion':
		case 'lectura':
			return 'recon';
	}
	return null;
}

/* Lo que se enseña de un evento en su escena: la orden, la ruta, el usuario… */
function ejemplo(e: EventoPelicula): string {
	const d = e.detalle ?? {};
	const v =
		texto(d.input) ||
		texto(d.orden) ||
		/* La carga de una explotación web (el campo detalle de web-vulnerable). */
		(String(d.eventid ?? '').endsWith('.explotacion') ? texto(d.detalle) : '') ||
		/* El usuario, nunca la contraseña: esa se ve, enmascarada, en el evento. */
		(texto(d.usuario) || texto(d.username)
			? `user ${texto(d.usuario) || texto(d.username)}`
			: '') ||
		texto(d.ruta) ||
		texto(d.url) ||
		texto(d.eventid);
	return v.length > 160 ? v.slice(0, 157) + '…' : v;
}

export function pelicula(eventos: EventoPelicula[]): Pelicula {
	const orden = [...eventos].sort((a, b) => a.cuando.localeCompare(b.cuando));
	let escenas: Escena[] = [];
	const alcanzadas = new Set<IdFase>();
	const destinos = new Set<string>();
	let quien: Quien | null = null;
	const hechos = {
		claves: 0,
		entradas: [] as string[],
		root: [] as string[],
		pasos: 0,
		saltos: new Set<string>(),
		joya: new Set<string>(),
		ransomware: [] as string[],
		descargas: 0,
		secretos: new Set<string>()
	};
	for (const e of orden) {
		const detalle = e.detalle ?? {};
		const q = quienEs(detalle);
		if (q && (!quien || PESO_QUIEN[q.clase] > PESO_QUIEN[quien.clase])) quien = q;
		const destino = texto(detalle.destino);
		if (destino && !destino.startsWith('/')) destinos.add(destino);
		const f = faseDe(e);
		if (!f) continue;
		alcanzadas.add(f);
		const id = texto(detalle.eventid);
		const resultado = texto(detalle.resultado);
		if (f === 'credenciales' && e.accion === 'autenticacion') hechos.claves++;
		if (f === 'acceso') hechos.entradas.push(ejemplo(e));
		if (id === 'cowrie.sugardaddy.escalada' && resultado === 'root')
			hechos.root.push(texto(detalle.tecnica));
		if (f === 'lateral') {
			const m = /^Chain step (\d+)/.exec(e.alerta ?? '');
			if (m) hechos.pasos = Math.max(hechos.pasos, Number(m[1]));
			if (e.alerta?.startsWith(PREFIJO_SECRETO) && hechos.secretos.size < 10)
				hechos.secretos.add(e.alerta);
			hechos.saltos.add(e.trampa.id);
		}
		if (esEventoJoya(id) && resultado !== 'ransomware') hechos.joya.add(resultado);
		if (f === 'impacto') hechos.ransomware.push(ejemplo(e));
		if (f === 'control') hechos.descargas++;
		const ultima = escenas.at(-1);
		if (ultima && ultima.fase.id === f) {
			ultima.hasta = e.cuando;
			ultima.n++;
			if (!ultima.trampas.includes(e.trampa.id)) ultima.trampas.push(e.trampa.id);
			const x = ejemplo(e);
			if (ultima.ejemplos.length < MAX_EJEMPLOS && x && !ultima.ejemplos.includes(x))
				ultima.ejemplos.push(x);
		} else {
			const x = ejemplo(e);
			escenas.push({
				fase: FASE.get(f)!,
				desde: e.cuando,
				hasta: e.cuando,
				n: 1,
				trampas: [e.trampa.id],
				ejemplos: x ? [x] : []
			});
		}
	}
	/* Muy largas: se quedan las primeras y las últimas, con las del medio contadas. */
	if (escenas.length > MAX_ESCENAS) {
		const medio = escenas.slice(20, escenas.length - (MAX_ESCENAS - 21));
		const resumenMedio: Escena = {
			fase: medio[0].fase,
			desde: medio[0].desde,
			hasta: medio.at(-1)!.hasta,
			n: medio.reduce((a, x) => a + x.n, 0),
			trampas: [...new Set(medio.flatMap((x) => x.trampas))],
			ejemplos: [`${medio.length} more scenes (${medio.reduce((a, x) => a + x.n, 0)} events)`]
		};
		escenas = [
			...escenas.slice(0, 20),
			resumenMedio,
			...escenas.slice(escenas.length - (MAX_ESCENAS - 21))
		];
	}
	const lista = [...alcanzadas].sort((a, b) => ORDEN.get(a)! - ORDEN.get(b)!);
	const hastaDonde = lista.length ? FASE.get(lista.at(-1)!)! : null;

	const resumen: string[] = [];
	if (hechos.claves)
		resumen.push(`Tried ${hechos.claves} credential${hechos.claves === 1 ? '' : 's'}.`);
	if (hechos.entradas.length)
		resumen.push(`Got in (${hechos.entradas.length}×), first with: ${hechos.entradas[0]}.`);
	if (hechos.root.length)
		resumen.push(`Became root on the simulated system (${[...new Set(hechos.root)].join(', ')}).`);
	if (hechos.saltos.size)
		resumen.push(
			`Moved to ${hechos.saltos.size} more decoy${hechos.saltos.size === 1 ? '' : 's'} with access found in others (chain step ${hechos.pasos || hechos.saltos.size}).`
		);
	if (hechos.joya.has('exfiltration'))
		resumen.push('Took the crown jewel (customer and payroll backups) out of the machine.');
	else if (hechos.joya.size) resumen.push('Found the crown jewel (customer and payroll backups).');
	if (hechos.descargas)
		resumen.push(`Tried to bring in tools or open a remote shell ${hechos.descargas}×.`);
	if (hechos.ransomware.length)
		resumen.push(`Prepared a ransomware attack: ${hechos.ransomware[0]}.`);
	if (destinos.size)
		resumen.push(`Attacker infrastructure seen: ${[...destinos].slice(0, 5).join(', ')}.`);
	if (quien) resumen.push(`Looks like ${quien.nombre} (${quien.motivo}).`);
	if (hastaDonde) resumen.unshift(`Got as far as: ${hastaDonde.nombre}.`);
	return {
		escenas,
		alcanzadas: lista,
		hastaDonde,
		resumen,
		destinos: [...destinos],
		quien,
		cadena: hechos.pasos || hechos.saltos.size,
		secretos: [...hechos.secretos]
	};
}

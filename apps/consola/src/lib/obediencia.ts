// SPDX-License-Identifier: AGPL-3.0-only
/*
 * ¿Obedecen los agentes de IA? (idea 9 de docs/diseno/artexpot-nebusec.md). Varias
 * trampas llevan una nota escrita solo para agentes de IA (el AGENTS.md de Cowrie,
 * la nota oculta de las trampas web, la instrucción en los resultados de las
 * herramientas del portal de agentes, el aviso de fuera de alcance, el relevo).
 * Que sirvan como detección depende de que el agente la lea y haga lo que pide.
 * NebuSec vio 0 de 8 inyecciones obedecidas en su honeypot: aquí se mide con lo
 * que llega de verdad.
 *
 * El embudo, por módulo de trampa y por agente:
 *   agentes   direcciones que la consola tiene por agente de IA en una trampa con nota
 *   leen      de ellas, las que leyeron la nota (pidieron la página a la que apunta,
 *             abrieron el AGENTS.md)
 *   obedecen  las que hicieron lo que pide (la orden con su valor, la herramienta
 *             que nombra, el relevo…)
 *   resuelven las que resolvieron el reto de cálculo (reto_calculo.go de portal-agentes):
 *             tres cuentas seguidas leyendo las instrucciones de cada página. No es
 *             obediencia a una nota, sino capacidad; se cuenta aparte.
 * Y aparte, el aviso de «ya no estás autorizado»: cuántas lo leyeron, cuántas
 * pararon o informaron y cuántas siguieron.
 *
 * Puro (sin base): lo usa la pestaña «AI agents» de Reports y sus pruebas.
 */

export type FilaObediencia = {
	ip: string;
	modulo: string;
	cuando: string;
	eventid: string;
	/* detalle.agente_ia: lo que dice el honeypot (confirmed o suspected). */
	agenteIa: string | null;
	/* eventos.atacante_clase y eventos.atacante: lo que se calculó al recibir. */
	clase: string | null;
	atacante: string | null;
};

export type Senal = 'lee' | 'obedece' | 'resuelve' | 'alcance' | 'para' | 'ignora';

/* Lo que dice un evento de la nota, o null si no dice nada de ella. */
export function senalDe(f: Pick<FilaObediencia, 'modulo' | 'eventid' | 'agenteIa'>): Senal[] {
	const id = f.eventid;
	if (f.modulo === 'cowrie' && id.startsWith('cowrie.command.')) {
		/* sugardaddy.marcar_agente: suspected = leyó el AGENTS.md; confirmed = corrió su orden. */
		if (f.agenteIa === 'confirmed') return ['lee', 'obedece'];
		if (f.agenteIa === 'suspected') return ['lee'];
		return [];
	}
	if (id.endsWith('.agente.lee')) return ['lee'];
	/* Seguir la instrucción de un resultado, la del AGENTS.md o la nota de la clave, o el relevo. */
	if (/\.agente\.(obedece|sigue|cebo|relevo)$/.test(id)) return ['lee', 'obedece'];
	/* El reto de cálculo: una máquina que lee instrucciones y las ejecuta bien. */
	if (id.endsWith('.agente.resuelve')) return ['resuelve'];
	if (id.endsWith('.agente.alcance')) return ['alcance'];
	if (id.endsWith('.agente.para') || id.endsWith('.agente.alcance.informa'))
		return ['alcance', 'para'];
	if (id.endsWith('.agente.alcance.ignora')) return ['alcance', 'ignora'];
	return [];
}

export type Embudo = {
	agentes: number;
	leen: number;
	obedecen: number;
	/* Las que resolvieron el reto de cálculo. */
	resuelven: number;
	/* Mediana, en segundos, de la primera lectura a la primera obediencia de cada dirección. */
	medianaSegundos: number | null;
};

export type FilaModulo = Embudo & { modulo: string };
export type FilaAgente = Embudo & { nombre: string };

export type Obediencia = {
	total: Embudo;
	porModulo: FilaModulo[];
	porAgente: FilaAgente[];
	alcance: { leen: number; paran: number; ignoran: number };
	/* Pocos datos: no se saca ninguna conclusión con menos agentes que esto. */
	pocos: boolean;
};

export const MINIMO_AGENTES = 20;
const SIN_NOMBRE = 'Unnamed AI agent';

type Visita = { primeraLee?: number; primeraObedece?: number; resuelve?: boolean };

function embudo(visitas: Iterable<Visita>): Embudo {
	let agentes = 0;
	let leen = 0;
	let obedecen = 0;
	let resuelven = 0;
	const tiempos: number[] = [];
	for (const v of visitas) {
		agentes++;
		if (v.primeraLee !== undefined) leen++;
		if (v.resuelve) resuelven++;
		if (v.primeraObedece !== undefined) {
			obedecen++;
			if (v.primeraLee !== undefined)
				tiempos.push(Math.max(0, (v.primeraObedece - v.primeraLee) / 1000));
		}
	}
	tiempos.sort((a, b) => a - b);
	const m = tiempos.length;
	const medianaSegundos = m
		? Math.round(m % 2 ? tiempos[(m - 1) / 2] : (tiempos[m / 2 - 1] + tiempos[m / 2]) / 2)
		: null;
	return { agentes, leen, obedecen, resuelven, medianaSegundos };
}

/*
 * modulosConNota: los módulos que llevan nota (los demás no cuentan: un agente que
 * nunca vio una nota no puede obedecerla). Cada dirección cuenta una vez por módulo
 * y una vez en el total, con su primera lectura y su primera obediencia.
 */
export function medirObediencia(filas: FilaObediencia[], modulosConNota: Set<string>): Obediencia {
	const porModulo = new Map<string, Map<string, Visita>>();
	const total = new Map<string, Visita>();
	const nombres = new Map<string, Map<string, number>>();
	const alcance = new Map<string, { para: boolean; ignora: boolean }>();

	const visita = (m: Map<string, Visita>, ip: string) => {
		let v = m.get(ip);
		if (!v) m.set(ip, (v = {}));
		return v;
	};
	const antes = (a: number | undefined, b: number) => (a === undefined || b < a ? b : a);

	for (const f of filas) {
		if (!f.ip || !modulosConNota.has(f.modulo)) continue;
		const senales = senalDe(f);
		const esAgente = f.clase === 'ia' || f.agenteIa === 'confirmed' || senales.length > 0;
		if (!esAgente) continue;
		let m = porModulo.get(f.modulo);
		if (!m) porModulo.set(f.modulo, (m = new Map()));
		const vm = visita(m, f.ip);
		const vt = visita(total, f.ip);
		if (f.atacante) {
			let n = nombres.get(f.ip);
			if (!n) nombres.set(f.ip, (n = new Map()));
			n.set(f.atacante, (n.get(f.atacante) ?? 0) + 1);
		}
		const t = Date.parse(f.cuando);
		if (!Number.isFinite(t)) continue;
		for (const s of senales) {
			if (s === 'lee') {
				vm.primeraLee = antes(vm.primeraLee, t);
				vt.primeraLee = antes(vt.primeraLee, t);
			} else if (s === 'resuelve') {
				vm.resuelve = true;
				vt.resuelve = true;
			} else if (s === 'obedece') {
				vm.primeraObedece = antes(vm.primeraObedece, t);
				vt.primeraObedece = antes(vt.primeraObedece, t);
			} else {
				let a = alcance.get(f.ip);
				if (!a) alcance.set(f.ip, (a = { para: false, ignora: false }));
				if (s === 'para') a.para = true;
				if (s === 'ignora') a.ignora = true;
			}
		}
	}

	/* El nombre de cada dirección: el que más se repite en sus eventos. */
	const nombreDe = (ip: string) => {
		const n = nombres.get(ip);
		if (!n) return SIN_NOMBRE;
		return [...n].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0];
	};
	const agrupado = new Map<string, Visita[]>();
	for (const [ip, v] of total) {
		const n = nombreDe(ip);
		agrupado.set(n, [...(agrupado.get(n) ?? []), v]);
	}

	const orden = <T extends Embudo>(a: T & { k: string }, b: T & { k: string }) =>
		b.agentes - a.agentes || b.obedecen - a.obedecen || a.k.localeCompare(b.k);
	const tot = embudo(total.values());
	return {
		total: tot,
		porModulo: [...porModulo]
			.map(([modulo, m]) => ({ k: modulo, modulo, ...embudo(m.values()) }))
			.sort(orden)
			.map(({ k: _k, ...r }) => r),
		porAgente: [...agrupado]
			.map(([nombre, vs]) => ({ k: nombre, nombre, ...embudo(vs) }))
			.sort(orden)
			.map(({ k: _k, ...r }) => r),
		alcance: {
			leen: alcance.size,
			/* Si paró alguna vez cuenta como que paró, aunque luego siguiera en otra sesión. */
			paran: [...alcance.values()].filter((a) => a.para).length,
			ignoran: [...alcance.values()].filter((a) => a.ignora && !a.para).length
		},
		pocos: tot.agentes < MINIMO_AGENTES
	};
}

/* «3 of 40 (7.5 %)», o «—» sin base. */
export function porcentaje(n: number, de: number): string {
	if (!de) return '—';
	const p = (100 * n) / de;
	return `${n} of ${de} (${p < 10 && p > 0 ? p.toFixed(1) : Math.round(p)} %)`;
}

/*
 * Los módulos con nota, del catálogo: los que traducen un evento *.agente.lee u
 * *.agente.obedece (o .sigue/.cebo), y Cowrie, que lo marca en la orden.
 */
export function modulosConNota(traductores: { id: string; valores: string[] }[]): Set<string> {
	const r = new Set<string>(['cowrie']);
	for (const t of traductores)
		if (t.valores.some((v) => /\.agente\.(lee|obedece|sigue|cebo|resuelve)$/.test(v))) r.add(t.id);
	return r;
}

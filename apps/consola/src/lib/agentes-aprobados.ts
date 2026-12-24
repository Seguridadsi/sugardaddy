// SPDX-License-Identifier: AGPL-3.0-only
import type { FichaAgente } from './ficha-agente';

/*
 * Agentes de IA aprobados (mejora 11 de «Lo que hace la IA en las trampas»,
 * docs/pendientes.md; Tracebit lo llama AI Posture): el cliente apunta los suyos
 * (Claude Code, Codex…) y la ficha del agente de un incidente dice si el que tocó la
 * trampa coincide con uno de ellos. Un agente aprobado que toca una trampa sigue
 * siendo un incidente (nadie legítimo la toca), pero cambia la pregunta: no «quién
 * ha entrado» sino «qué le hemos dado a leer a nuestro propio agente».
 *
 * Coincide por texto, sin mayúsculas ni acentos, contra lo que la ficha ya sabe del
 * agente: la herramienta reconocida, el modelo y el cliente MCP declarados y lo que
 * dijo de sí. Lo declarado lo puede inventar el atacante: la ficha lo dice así.
 */

export const MIN_AGENTE_APROBADO = 3;
export const MAX_AGENTES_APROBADOS = 20;
const MAX_LARGO = 80;

const normal = (t: string) => t.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().trim();

export function leerAgentesAprobados(
	texto: string
): { ok: true; lista: string[] } | { ok: false; error: string } {
	const lista = [
		...new Set(
			texto
				.split(/[\n,]+/)
				.map((p) => p.trim())
				.filter(Boolean)
		)
	];
	const cortos = lista.filter((p) => normal(p).length < MIN_AGENTE_APROBADO);
	if (cortos.length)
		return {
			ok: false,
			error: `Each name needs at least ${MIN_AGENTE_APROBADO} letters (${cortos.join(', ')}).`
		};
	if (lista.some((p) => p.length > MAX_LARGO))
		return { ok: false, error: `Each name can have at most ${MAX_LARGO} characters.` };
	if (lista.length > MAX_AGENTES_APROBADOS)
		return { ok: false, error: `At most ${MAX_AGENTES_APROBADOS} agents.` };
	return { ok: true, lista };
}

/* El nombre aprobado con el que coincide el agente de la ficha, o null. */
export function agenteAprobado(
	ficha: Pick<FichaAgente, 'herramienta' | 'modelo' | 'clienteMcp' | 'dijo'>,
	aprobados: readonly string[]
): string | null {
	const sabido = [ficha.herramienta, ficha.modelo, ficha.clienteMcp, ...ficha.dijo]
		.filter((v): v is string => !!v)
		.map(normal);
	if (!sabido.length) return null;
	return aprobados.find((a) => sabido.some((s) => s.includes(normal(a)))) ?? null;
}

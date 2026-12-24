// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El filtro «quién ataca» de Events, su CSV, la API y el MCP: por la clase guardada al
 * recibir (eventos.atacante_clase, de quienEs). «ia» son los agentes de IA de ataque, los
 * mismos que cuenta Inicio; los rastreadores que dicen su nombre (GPTBot, ClaudeBot…) no
 * atacan y van aparte, en «rastreador». Es una pista sacada de lo que mandó el atacante.
 */
export const FILTROS_QUIEN = [
	'ia',
	'rastreador',
	'ataque',
	'barrido',
	'programa',
	'persona',
	'navegador'
] as const;
export type FiltroQuien = (typeof FILTROS_QUIEN)[number];

export const NOMBRE_FILTRO_QUIEN: Record<FiltroQuien, string> = {
	ia: 'AI attack agents',
	rastreador: 'AI crawlers',
	ataque: 'Attack tools',
	barrido: 'Internet scanners',
	programa: 'Scripts',
	persona: 'People',
	navegador: 'Browsers'
};

/* Los mismos filtros con el nombre que llevan en la API y en el MCP. */
export const QUIEN_API = {
	ai_agent: 'ia',
	ai_crawler: 'rastreador',
	attack_tool: 'ataque',
	internet_scanner: 'barrido',
	script: 'programa',
	person: 'persona',
	browser: 'navegador'
} as const satisfies Record<string, FiltroQuien>;
export type QuienApi = keyof typeof QUIEN_API;
export const QUIENES_API = Object.keys(QUIEN_API) as [QuienApi, ...QuienApi[]];

export const filtroQuien = (v: string | null | undefined): FiltroQuien | undefined =>
	FILTROS_QUIEN.find((x) => x === v);

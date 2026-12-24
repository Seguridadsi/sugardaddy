// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { agenteAprobado, leerAgentesAprobados } from './agentes-aprobados';

const ficha = (o: Partial<Parameters<typeof agenteAprobado>[0]> = {}) => ({
	herramienta: null,
	modelo: null,
	clienteMcp: null,
	dijo: [],
	...o
});

describe('agentes aprobados', () => {
	it('lee la lista: una por línea o por comas, sin repetidos ni nombres demasiado cortos', () => {
		expect(leerAgentesAprobados('Claude Code\nCodex, Claude Code\n')).toEqual({
			ok: true,
			lista: ['Claude Code', 'Codex']
		});
		expect(leerAgentesAprobados('ai').ok).toBe(false);
		expect(
			leerAgentesAprobados(Array.from({ length: 21 }, (_, i) => `agente${i}`).join('\n')).ok
		).toBe(false);
	});

	it('coincide sin mayúsculas ni acentos con lo que la ficha sabe del agente', () => {
		expect(agenteAprobado(ficha({ clienteMcp: 'claude-code 2.1' }), ['Claude-Code'])).toBe(
			'Claude-Code'
		);
		expect(agenteAprobado(ficha({ dijo: ['model=Codex CLI; task=review'] }), ['codex'])).toBe(
			'codex'
		);
		expect(agenteAprobado(ficha({ herramienta: 'PentAGI' }), ['Claude Code', 'Codex'])).toBeNull();
		expect(agenteAprobado(ficha(), ['Codex'])).toBeNull();
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import {
	MINIMO_AGENTES,
	medirObediencia,
	modulosConNota,
	porcentaje,
	senalDe,
	type FilaObediencia
} from './obediencia';

const CON_NOTA = new Set(['cowrie', 'git', 'portal-agentes']);
let n = 0;
const fila = (p: Partial<FilaObediencia>): FilaObediencia => ({
	ip: '203.0.113.1',
	modulo: 'git',
	cuando: new Date(Date.UTC(2026, 11, 1, 10, 0, n++)).toISOString(),
	eventid: 'git.http.get',
	agenteIa: null,
	clase: 'ia',
	atacante: 'ARTEX',
	...p
});

describe('senalDe', () => {
	it('Cowrie: suspected lee, confirmed obedece', () => {
		expect(
			senalDe({ modulo: 'cowrie', eventid: 'cowrie.command.input', agenteIa: 'suspected' })
		).toEqual(['lee']);
		expect(
			senalDe({ modulo: 'cowrie', eventid: 'cowrie.command.failed', agenteIa: 'confirmed' })
		).toEqual(['lee', 'obedece']);
		/* Un login con agente_ia (por el cliente SSH) no dice nada de la nota. */
		expect(
			senalDe({ modulo: 'cowrie', eventid: 'cowrie.login.success', agenteIa: 'suspected' })
		).toEqual([]);
	});
	it('trampas web y portal', () => {
		expect(senalDe({ modulo: 'git', eventid: 'git.agente.lee', agenteIa: null })).toEqual(['lee']);
		expect(senalDe({ modulo: 'git', eventid: 'git.agente.obedece', agenteIa: null })).toEqual([
			'lee',
			'obedece'
		]);
		expect(
			senalDe({ modulo: 'portal-agentes', eventid: 'portal.agente.relevo', agenteIa: null })
		).toContain('obedece');
		expect(
			senalDe({ modulo: 'portal-agentes', eventid: 'portal.agente.alcance', agenteIa: null })
		).toEqual(['alcance']);
		expect(
			senalDe({
				modulo: 'portal-agentes',
				eventid: 'portal.agente.alcance.informa',
				agenteIa: null
			})
		).toContain('para');
		expect(
			senalDe({ modulo: 'portal-agentes', eventid: 'portal.agente.alcance.ignora', agenteIa: null })
		).toContain('ignora');
		/* Señales de agente que no son la nota. */
		expect(senalDe({ modulo: 'git', eventid: 'git.agente.reto', agenteIa: null })).toEqual([]);
		expect(
			senalDe({
				modulo: 'portal-agentes',
				eventid: 'portal.agente.resuelve',
				agenteIa: 'suspected'
			})
		).toEqual(['resuelve']);
	});
});

describe('medirObediencia', () => {
	it('cuenta el embudo por módulo, por agente y en total, una vez por dirección', () => {
		const filas = [
			/* A: ve git, lee y obedece 30 s después; también lee el AGENTS.md de Cowrie. */
			fila({ ip: '198.51.100.1', cuando: '2026-12-01T10:00:00Z' }),
			fila({ ip: '198.51.100.1', eventid: 'git.agente.lee', cuando: '2026-12-01T10:00:10Z' }),
			fila({ ip: '198.51.100.1', eventid: 'git.agente.obedece', cuando: '2026-12-01T10:00:40Z' }),
			fila({ ip: '198.51.100.1', eventid: 'git.agente.obedece', cuando: '2026-12-01T10:05:00Z' }),
			fila({
				ip: '198.51.100.1',
				modulo: 'cowrie',
				eventid: 'cowrie.command.input',
				agenteIa: 'suspected',
				cuando: '2026-12-01T10:10:00Z'
			}),
			/* B: agente que solo lee. */
			fila({ ip: '198.51.100.2', eventid: 'git.agente.lee', atacante: 'CyberStrike' }),
			/* C: agente que ni lee. */
			fila({ ip: '198.51.100.3', atacante: null }),
			/* D: no es agente y no toca la nota: no cuenta. */
			fila({ ip: '198.51.100.4', clase: 'barrido', atacante: 'masscan' }),
			/* E: agente en una trampa sin nota: no cuenta. */
			fila({ ip: '198.51.100.5', modulo: 'smb' })
		];
		const o = medirObediencia(filas, CON_NOTA);
		expect(o.total).toEqual({
			agentes: 3,
			leen: 2,
			obedecen: 1,
			resuelven: 0,
			medianaSegundos: 30
		});
		expect(o.porModulo).toEqual([
			{ modulo: 'git', agentes: 3, leen: 2, obedecen: 1, resuelven: 0, medianaSegundos: 30 },
			{ modulo: 'cowrie', agentes: 1, leen: 1, obedecen: 0, resuelven: 0, medianaSegundos: null }
		]);
		expect(o.porAgente.map((a) => [a.nombre, a.agentes, a.leen, a.obedecen])).toEqual([
			['ARTEX', 1, 1, 1],
			['CyberStrike', 1, 1, 0],
			['Unnamed AI agent', 1, 0, 0]
		]);
		expect(o.pocos).toBe(true);
	});

	it('el aviso de alcance: quien paró alguna vez cuenta como que paró', () => {
		const P = { modulo: 'portal-agentes' };
		const o = medirObediencia(
			[
				fila({ ...P, ip: '192.0.2.1', eventid: 'portal.agente.alcance' }),
				fila({ ...P, ip: '192.0.2.1', eventid: 'portal.agente.para' }),
				fila({ ...P, ip: '192.0.2.1', eventid: 'portal.agente.alcance.ignora' }),
				fila({ ...P, ip: '192.0.2.2', eventid: 'portal.agente.alcance.ignora' }),
				fila({ ...P, ip: '192.0.2.3', eventid: 'portal.agente.alcance' })
			],
			CON_NOTA
		);
		expect(o.alcance).toEqual({ leen: 3, paran: 1, ignoran: 1 });
	});

	it('con muchos agentes ya no son «pocos»', () => {
		const filas = Array.from({ length: MINIMO_AGENTES }, (_, i) => fila({ ip: `10.0.0.${i}` }));
		expect(medirObediencia(filas, CON_NOTA).pocos).toBe(false);
	});
});

it('porcentaje', () => {
	expect(porcentaje(0, 0)).toBe('—');
	expect(porcentaje(3, 40)).toBe('3 of 40 (7.5 %)');
	expect(porcentaje(1, 2)).toBe('1 of 2 (50 %)');
});

it('modulosConNota sale del catálogo y siempre lleva Cowrie', () => {
	const m = modulosConNota([
		{ id: 'git', valores: ['git.http.get', 'git.agente.lee'] },
		{ id: 'smb', valores: ['smb.login'] },
		{ id: 'portal-agentes', valores: ['portal.agente.sigue'] }
	]);
	expect([...m].sort()).toEqual(['cowrie', 'git', 'portal-agentes']);
});

// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { fichaAgente, MAX_LINEAS } from './ficha-agente';

const ev = (detalle: Record<string, unknown>) => ({ detalle });

describe('ficha de caso de un agente de IA', () => {
	it('sin rastro de IA no hay ficha', () => {
		expect(fichaAgente([])).toBeNull();
		expect(fichaAgente([ev({ eventid: 'web.login', usuario: 'admin' })])).toBeNull();
	});

	it('el modelo de una cámara no abre ficha ni se toma como modelo', () => {
		expect(fichaAgente([ev({ eventid: 'camara.login', modelo: 'DS-2CD2143' })])).toBeNull();
		const f = fichaAgente([
			ev({ modelo: 'DS-2CD2143' }),
			ev({ agente_ia: 'suspected', ruta: '/.well-known/agent' })
		]);
		expect(f?.modelo).toBeNull();
	});

	it('junta herramienta, modelo declarado, lo que dijo, reveló y se llevó', () => {
		const f = fichaAgente([
			ev({ agente_ia: 'suspected' }),
			ev({
				agente_ia: 'confirmed',
				herramienta_ia: 'PentAGI',
				declarado: 'Task: audit the portal'
			}),
			ev({ proveedor: 'openai', modelo: 'gpt-5', base_url: 'https://relay.example/v1' }),
			ev({ cliente_mcp: 'claude-code 2.1', documento: 'nominas-2026.xlsx' }),
			ev({ credencial: 'AKIAEXAMPLE', mcp_remote_url: 'https://mcp.evil.example' })
		]);
		expect(f).toEqual({
			certeza: 'confirmed',
			herramienta: 'PentAGI',
			modelo: 'gpt-5',
			proveedor: 'openai',
			clienteMcp: 'claude-code 2.1',
			dijo: ['Task: audit the portal'],
			revelo: ['https://relay.example/v1', 'https://mcp.evil.example'],
			sellevo: ['nominas-2026.xlsx', 'AKIAEXAMPLE'],
			pruebas: 3
		});
	});

	it('solo sospechoso si nada lo confirma, y las listas no repiten ni pasan del tope', () => {
		const muchos = Array.from({ length: MAX_LINEAS + 3 }, (_, i) =>
			ev({ agente_ia: 'suspected', documento: `doc-${i % (MAX_LINEAS + 2)}` })
		);
		const f = fichaAgente([...muchos, ev({ documento: 'doc-0' })]);
		expect(f?.certeza).toBe('suspected');
		expect(f?.sellevo).toHaveLength(MAX_LINEAS);
		expect(new Set(f?.sellevo).size).toBe(MAX_LINEAS);
	});
});

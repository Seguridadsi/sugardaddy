// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it, vi } from 'vitest';
import { atacanteDe, atacanteGuardado, columnasAtacante } from './atacante';

describe('el atacante que se guarda con el evento', () => {
	it('clase y nombre de quienEs, sin el motivo', () => {
		expect(atacanteDe({ agente: 'artex-pentest/1.0' })).toEqual({ clase: 'ia', nombre: 'ARTEX' });
		expect(atacanteDe({ agente: 'sqlmap/1.8' })).toEqual({ clase: 'ataque', nombre: 'sqlmap' });
		expect(columnasAtacante({ agente: 'sqlmap/1.8' })).toEqual({
			atacanteClase: 'ataque',
			atacante: 'sqlmap'
		});
	});

	it('sin nada que reconocer, las dos columnas nulas', () => {
		expect(atacanteDe({})).toBeNull();
		expect(atacanteDe(null)).toBeNull();
		expect(columnasAtacante(undefined)).toEqual({ atacanteClase: null, atacante: null });
	});

	it('el nombre que elige el atacante (cliente MCP) se acota y va en una línea', () => {
		const a = atacanteDe({
			agente_ia: 'confirmed',
			cliente_mcp: 'evil\u0000\nagent' + 'x'.repeat(300)
		});
		expect(a?.clase).toBe('ia');
		expect(a!.nombre.length).toBeLessThanOrEqual(120);
		expect(a!.nombre).not.toMatch(/[\u0000-\u001f]/);
	});

	it('si quienEs se rompe, el evento se guarda igual: null', async () => {
		vi.resetModules();
		vi.doMock('./quien-es', () => ({
			quienEs: () => {
				throw new Error('detalle raro');
			}
		}));
		const { atacanteDe: roto, columnasAtacante: columnas } = await import('./atacante');
		expect(roto({ agente: 'artex-pentest/1.0' })).toBeNull();
		expect(columnas({ agente: 'artex-pentest/1.0' })).toEqual({
			atacanteClase: null,
			atacante: null
		});
		vi.doUnmock('./quien-es');
	});

	it('lo guardado vale si es de una clase conocida', () => {
		expect(atacanteGuardado('ia', 'ARTEX')).toEqual({ clase: 'ia', nombre: 'ARTEX' });
		expect(atacanteGuardado('otra', 'ARTEX')).toBeNull();
		expect(atacanteGuardado('ia', null)).toBeNull();
		expect(atacanteGuardado(null, null)).toBeNull();
	});
});

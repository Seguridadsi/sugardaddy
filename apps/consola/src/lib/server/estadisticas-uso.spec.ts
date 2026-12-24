// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las estadísticas de uso anónimas (estadisticas-uso.ts), sin base: cómo se juntan los
 * pasos, qué apaga el .env y qué versión sale.
 */
import { describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: {} }));
vi.mock('./db', () => ({ db: {}, schema: {} }));
vi.mock('./canal', () => ({ gestionadoPorPanel: async () => false, urlPanelValida: () => true }));
vi.mock('./consultas', () => ({ auditar: async () => {}, cabecera: async () => ({}) }));
vi.mock('./edicion', () => ({ esCommunity: () => true }));

const { apagadoEnEnv, juntarPasos, versionValida, PASOS } = await import('./estadisticas-uso');

describe('estadísticas de uso', () => {
	it('un paso alcanzado no se pierde y se queda el día más antiguo', () => {
		expect(
			juntarPasos(
				{ instalado: '2026-11-01', integracion: '2026-11-10' },
				{ instalado: '2026-11-03', trampa: '2026-11-02' },
				'2026-11-28'
			)
		).toEqual({ instalado: '2026-11-01', trampa: '2026-11-02', integracion: '2026-11-10' });
	});

	it('no manda días del futuro ni lo que no es un día', () => {
		expect(
			juntarPasos(
				{ trampa: '2026-12-01', registro: 'ayer' as never },
				{ instalado: '2026-11-28' },
				'2026-11-28'
			)
		).toEqual({ instalado: '2026-11-28' });
	});

	it('solo los cinco pasos del contrato', () => {
		expect(PASOS).toEqual(['instalado', 'trampa', 'registro', 'sede', 'integracion']);
		expect(juntarPasos({ otro: '2026-11-01' } as never, {}, '2026-11-28')).toEqual({});
	});

	it('ESTADISTICAS_USO=no (o off, 0, false) lo apaga; vacío o cualquier otra cosa, no', () => {
		for (const v of ['no', 'NO', ' off ', '0', 'false'])
			expect(apagadoEnEnv({ ESTADISTICAS_USO: v })).toBe(true);
		for (const v of [undefined, '', 'si', 'yes', '1'])
			expect(apagadoEnEnv({ ESTADISTICAS_USO: v })).toBe(false);
	});

	it('una versión rara sale como 0.0.0', () => {
		expect(versionValida('0.34.0')).toBe('0.34.0');
		expect(versionValida('0.34.0-rc.1')).toBe('0.34.0-rc.1');
		expect(versionValida('nodo-mad01')).toBe('0.0.0');
		expect(versionValida('1.2.3; rm -rf')).toBe('0.0.0');
	});
});

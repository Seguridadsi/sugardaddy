// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Lo que comparte un Community registrado (compartir-agentes.ts): solo lo que tiene agente
 * de IA, y de cada una solo la IP, el agente, el tipo de trampa y la hora; encendido de
 * serie, apagable; con su marca, que solo avanza si el panel lo recibió todo; y el 429 se
 * respeta. La base, el registro y la inteligencia se simulan.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { IndicadorSubida } from '@sugardaddy/canal';

const bd = vi.hoisted(() => ({ ajustes: new Map<string, unknown>() }));
vi.mock('./db', () => ({
	schema: { ajustes: { clave: 'clave' } },
	db: {
		select: () => ({
			from: () => ({
				where: async (c: { clave: string }) =>
					bd.ajustes.has(c.clave) ? [{ valor: bd.ajustes.get(c.clave) }] : []
			})
		}),
		insert: () => ({
			values: (v: { clave: string; valor: unknown }) => ({
				onConflictDoUpdate: async () => void bd.ajustes.set(v.clave, v.valor)
			})
		})
	}
}));
vi.mock('drizzle-orm', async (original) => ({
	...(await original<typeof import('drizzle-orm')>()),
	eq: (_: unknown, clave: string) => ({ clave })
}));
vi.mock('./consultas', () => ({ auditar: vi.fn(async () => {}) }));
const intel = vi.hoisted(() => ({
	pendientes: [] as IndicadorSubida[],
	marcas: [] as { hasta: string; clave: string }[]
}));
vi.mock('./inteligencia', () => ({
	indicadoresPendientes: vi.fn(async () => ({ indicadores: intel.pendientes, hasta: 'H' })),
	marcarSubidos: vi.fn(
		async (hasta: string, clave: string) => void intel.marcas.push({ hasta, clave })
	)
}));
const reg = vi.hoisted(() => ({
	puede: true,
	tiene: true,
	enviados: [] as IndicadorSubida[][],
	respuesta: { ok: true, aceptados: 1 } as unknown
}));
vi.mock('./registro', () => ({
	puedeRegistrarse: async () => reg.puede,
	tieneRegistro: async () => reg.tiene,
	indicadoresPorRegistro: vi.fn(async (l: IndicadorSubida[]) => {
		reg.enviados.push(l);
		return reg.respuesta;
	})
}));

const m = await import('./compartir-agentes');
const { indicadoresPendientes } = await import('./inteligencia');

const ind = (valor: string, agentes?: string[]): IndicadorSubida => ({
	valor,
	clase: 'ip',
	tipo: 'contenedor',
	modulos: ['cowrie'],
	primeraVez: '2026-11-29T10:00:00.000Z',
	eventos: 40,
	conexion: 'tcp',
	tecnicas: ['T1110'],
	sensores: [{ pais: 'ES', eventos: 40, modulos: ['cowrie'] }],
	...(agentes ? { agentes } : {})
});

beforeEach(() => {
	bd.ajustes.clear();
	intel.pendientes = [];
	intel.marcas = [];
	reg.puede = true;
	reg.tiene = true;
	reg.enviados = [];
	reg.respuesta = { ok: true, aceptados: 1 };
});

describe('compartir los agentes de IA desde Community', () => {
	it('recorta: solo con agente del vocabulario, y sin recuento, técnicas ni sensores', () => {
		expect(
			m.recortar([
				ind('45.155.205.1', ['ARTEX', 'inventado']),
				ind('45.155.205.2'),
				ind('45.155.205.3', ['x'])
			])
		).toEqual([
			{
				valor: '45.155.205.1',
				clase: 'ip',
				tipo: 'contenedor',
				modulos: ['cowrie'],
				primeraVez: '2026-11-29T10:00:00.000Z',
				eventos: 1,
				conexion: 'tcp',
				agentes: ['ARTEX']
			}
		]);
	});

	it('encendido de serie: manda lo recortado y avanza su propia marca', async () => {
		expect((await m.compartirAgentes()).activo).toBe(true);
		intel.pendientes = [ind('45.155.205.1', ['ARTEX']), ind('45.155.205.2')];
		expect(await m.compartirAgentesIa()).toBe('compartido');
		expect(indicadoresPendientes).toHaveBeenLastCalledWith('indicadores-community');
		expect(reg.enviados).toHaveLength(1);
		expect(reg.enviados[0].map((i) => i.valor)).toEqual(['45.155.205.1']);
		expect(intel.marcas).toEqual([{ hasta: 'H', clave: 'indicadores-community' }]);
	});

	it('apagado no manda nada; al encenderlo, la marca empieza en ese momento', async () => {
		await m.guardarCompartirAgentes('admin', false);
		intel.pendientes = [ind('45.155.205.1', ['ARTEX'])];
		expect(await m.compartirAgentesIa()).toBe('apagado');
		expect(reg.enviados).toHaveLength(0);
		await m.guardarCompartirAgentes('admin', true);
		expect(intel.marcas).toHaveLength(1);
		expect(intel.marcas[0].clave).toBe('indicadores-community');
		expect(Date.parse(intel.marcas[0].hasta)).toBeGreaterThan(Date.now() - 5000);
	});

	it('sin registro o en un nodo que no se registra, ni mira', async () => {
		reg.tiene = false;
		expect(await m.compartirAgentesIa()).toBe('no-toca');
		reg.tiene = true;
		reg.puede = false;
		expect(await m.compartirAgentesIa()).toBe('no-toca');
		expect(reg.enviados).toHaveLength(0);
	});

	it('sin red no avanza la marca; con 429 espera lo que diga el panel', async () => {
		intel.pendientes = [ind('45.155.205.1', ['ARTEX'])];
		reg.respuesta = { ok: false, reintentar: null };
		expect(await m.compartirAgentesIa()).toBe('fallo');
		expect(intel.marcas).toHaveLength(0);
		reg.respuesta = { ok: false, reintentar: 7200 };
		const ahora = Date.now();
		expect(await m.compartirAgentesIa(ahora)).toBe('fallo');
		reg.respuesta = { ok: true, aceptados: 1 };
		expect(await m.compartirAgentesIa(ahora + 3600_000)).toBe('esperando');
		expect(await m.compartirAgentesIa(ahora + 7300_000)).toBe('compartido');
		expect(intel.marcas).toHaveLength(1);
	});
});

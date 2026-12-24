// SPDX-License-Identifier: AGPL-3.0-only
/* Las tareas en segundo plano de la consola (tareas.ts): cómo se apuntan y qué avisa. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
	estadoTareas,
	olvidarTareas,
	problemasDeTareas,
	queHace,
	tarea,
	type EstadoTarea
} from './tareas';

afterEach(() => olvidarTareas());

const esperar = () => new Promise((r) => setTimeout(r, 0));

describe('tarea', () => {
	it('apunta el éxito y los fallos seguidos, y nunca lanza', async () => {
		const error = vi.spyOn(console, 'error').mockImplementation(() => {});
		let falla = true;
		let ahora = 1000;
		const t = tarea(
			'webhook',
			30_000,
			async () => {
				if (falla) throw new Error('sin red');
			},
			() => ahora
		);
		t();
		await esperar();
		t();
		await esperar();
		let [e] = estadoTareas();
		expect(e).toMatchObject({ nombre: 'webhook', fallos: 2, error: 'sin red', enCurso: 0 });
		expect(error).toHaveBeenCalledWith('[webhook]', expect.any(Error));
		falla = false;
		ahora = 5000;
		t();
		await esperar();
		[e] = estadoTareas();
		expect(e).toMatchObject({ fallos: 0, error: null, ultimoOk: 5000, desde: null });
		error.mockRestore();
	});

	it('una que no acaba queda en marcha desde que empezó', async () => {
		let soltar = () => {};
		const t = tarea(
			'canario',
			60_000,
			() => new Promise<void>((r) => (soltar = r)),
			() => 7
		);
		t();
		expect(estadoTareas()[0]).toMatchObject({ enCurso: 1, desde: 7 });
		soltar();
		await esperar();
		expect(estadoTareas()[0]).toMatchObject({ enCurso: 0, desde: null, ultimoOk: 7 });
	});
});

describe('problemasDeTareas', () => {
	const base: EstadoTarea = {
		nombre: 'conservacion',
		cadaMs: 3_600_000,
		enCurso: 0,
		desde: null,
		ultimoOk: null,
		ultimoFallo: null,
		fallos: 0,
		error: null
	};
	const AHORA = 100 * 3_600_000;

	it('sana, no avisa', () => {
		expect(problemasDeTareas([base], AHORA)).toEqual([]);
	});

	it('3 fallos seguidos', () => {
		expect(problemasDeTareas([{ ...base, fallos: 2 }], AHORA)).toEqual([]);
		const [p] = problemasDeTareas([{ ...base, fallos: 3 }], AHORA);
		expect(p).toMatchObject({
			clave: 'tarea:conservacion',
			codigo: 'salud.tarea-fallando',
			sobre: { tipo: 'nodo', id: 'tarea:conservacion' }
		});
		expect(p.texto).toContain('retention');
	});

	it('colgada: 3 veces su intervalo, y nunca menos de media hora', () => {
		const en = (minutos: number, cadaMs = base.cadaMs) =>
			problemasDeTareas([{ ...base, cadaMs, enCurso: 1, desde: AHORA - minutos * 60_000 }], AHORA);
		expect(en(179)).toEqual([]);
		expect(en(180)[0].codigo).toBe('salud.tarea-colgada');
		/* Una de cada minuto no se da por colgada a los 3 minutos. */
		expect(en(29, 60_000)).toEqual([]);
		expect(en(30, 60_000)[0].codigo).toBe('salud.tarea-colgada');
	});
});

describe('queHace', () => {
	/* Repaso de KEBAPS (2026-12-03): «Incidentes-resumen» salía en español en Health. */
	it('cada tarea que arranca la consola dice en inglés qué hace', () => {
		const hooks = readFileSync(
			fileURLToPath(new URL('../../hooks.server.ts', import.meta.url)),
			'utf8'
		);
		const nombres = [...hooks.matchAll(/\btarea\(\s*'([^']+)'/g)].map((m) => m[1]!);
		expect(nombres.length).toBeGreaterThan(0);
		for (const n of nombres) expect(queHace(n), n).not.toBe(n);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
	MAX_LINEAS_EDL,
	MS_CACHE_EDL,
	_vaciarCacheEdl,
	lineasEdl,
	respuestaTextoEdl
} from './edl-respuesta';

beforeEach(() => {
	_vaciarCacheEdl();
	vi.restoreAllMocks();
});

describe('EDL: caché y tope', () => {
	it('peticiones a la vez comparten UNA generación, y otra pasada la caché genera de nuevo', async () => {
		const generar = vi.fn(async () => ['1.1.1.1']);
		await Promise.all([1, 2, 3, 4, 5].map(() => lineasEdl('ip', generar, 1_000)));
		expect(generar).toHaveBeenCalledTimes(1);
		await lineasEdl('ip', generar, 1_000 + MS_CACHE_EDL - 1);
		expect(generar).toHaveBeenCalledTimes(1);
		await lineasEdl('ip', generar, 1_000 + MS_CACHE_EDL + 1);
		expect(generar).toHaveBeenCalledTimes(2);
	});

	it('cada lista tiene su caché', async () => {
		const a = vi.fn(async () => ['1.1.1.1']);
		const b = vi.fn(async () => ['a.example']);
		expect((await lineasEdl('ip', a, 1)).lineas).toEqual(['1.1.1.1']);
		expect((await lineasEdl('dominios', b, 1)).lineas).toEqual(['a.example']);
	});

	it('un fallo no se recuerda', async () => {
		const generar = vi
			.fn<() => Promise<string[]>>()
			.mockRejectedValueOnce(new Error('base caída'))
			.mockResolvedValue(['2.2.2.2']);
		await expect(lineasEdl('ip', generar, 1)).rejects.toThrow('base caída');
		expect((await lineasEdl('ip', generar, 2)).lineas).toEqual(['2.2.2.2']);
	});

	it('corta en el tope, lo dice en la cabecera y lo deja en el registro', async () => {
		const aviso = vi.spyOn(console, 'warn').mockImplementation(() => {});
		const todas = Array.from(
			{ length: MAX_LINEAS_EDL + 7 },
			(_, i) => `10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`
		);
		const r = await respuestaTextoEdl('ip', async () => todas);
		expect(r.cuerpo.split('\n')).toHaveLength(MAX_LINEAS_EDL + 1);
		expect(r.headers['x-edl-truncated']).toBe('7');
		expect(aviso).toHaveBeenCalledTimes(1);
		/* Dentro de la caché no se vuelve a avisar. */
		await respuestaTextoEdl('ip', async () => todas);
		expect(aviso).toHaveBeenCalledTimes(1);
	});

	it('bajo el tope no lleva cabecera de corte', async () => {
		const r = await respuestaTextoEdl('ip', async () => ['1.1.1.1', '2.2.2.2']);
		expect(r.cuerpo).toBe('1.1.1.1\n2.2.2.2\n');
		expect(r.headers['x-edl-truncated']).toBeUndefined();
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it, vi } from 'vitest';
import { calculoEnFondo } from './calculo-en-fondo';

/* Una promesa que se resuelve cuando la prueba quiere. */
function aMano<T>() {
	let resolver!: (v: T) => void;
	let rechazar!: (e: unknown) => void;
	const p = new Promise<T>((r, j) => ((resolver = r), (rechazar = j)));
	return { p, resolver, rechazar };
}

describe('cálculo en segundo plano', () => {
	it('la pantalla no espera: la primera vez da el inicial y lanza el cálculo', async () => {
		const c = aMano<number>();
		const calcular = vi.fn(() => c.p);
		const x = calculoEnFondo('prueba', 1000, calcular, 0);
		expect(x.leer()).toBe(0);
		expect(calcular).toHaveBeenCalledTimes(1);
		c.resolver(7);
		await x.actualizar();
		expect(x.leer()).toBe(7);
	});

	it('solo un cálculo a la vez, aunque lean muchos', () => {
		const c = aMano<number>();
		const calcular = vi.fn(() => c.p);
		const x = calculoEnFondo('prueba', 1000, calcular, 0);
		for (let i = 0; i < 10; i++) x.leer();
		expect(calcular).toHaveBeenCalledTimes(1);
	});

	it('mientras no caduca, no recalcula; al caducar, sigue dando el viejo y pide uno nuevo', async () => {
		let ahora = 0;
		let n = 0;
		const calcular = vi.fn(async () => ++n);
		const x = calculoEnFondo('prueba', 1000, calcular, 0, () => ahora);
		await x.actualizar();
		ahora = 999;
		expect(x.leer()).toBe(1);
		expect(calcular).toHaveBeenCalledTimes(1);
		ahora = 1000;
		expect(x.leer()).toBe(1);
		expect(calcular).toHaveBeenCalledTimes(2);
		await x.actualizar();
		expect(x.leer()).toBe(2);
	});

	it('un fallo deja el último bueno y no se reintenta en cada lectura', async () => {
		let ahora = 0;
		const error = vi.spyOn(console, 'error').mockImplementation(() => {});
		let falla = false;
		const calcular = vi.fn(async () => {
			if (falla) throw new Error('sin base');
			return 5;
		});
		const x = calculoEnFondo('prueba', 10 * 60_000, calcular, 0, () => ahora);
		await x.actualizar();
		falla = true;
		ahora = 10 * 60_000;
		await x.actualizar();
		expect(x.leer()).toBe(5);
		expect(calcular).toHaveBeenCalledTimes(2);
		ahora += 30_000;
		x.leer();
		expect(calcular).toHaveBeenCalledTimes(2);
		expect(error).toHaveBeenCalled();
		error.mockRestore();
	});

	it('leerEsperando espera solo al primer cálculo; después da lo último sin esperar', async () => {
		let n = 0;
		let ahora = 0;
		const c = aMano<number>();
		const calcular = vi.fn(() => (++n === 1 ? Promise.resolve(5) : c.p));
		const x = calculoEnFondo('prueba', 1000, calcular, 0, () => ahora);
		expect(await x.leerEsperando()).toBe(5);
		ahora = 2000;
		/* Caducado: lanza otro, pero no lo espera. */
		expect(await x.leerEsperando()).toBe(5);
		expect(calcular).toHaveBeenCalledTimes(2);
		c.resolver(9);
		await x.actualizar();
		expect(await x.leerEsperando()).toBe(9);
	});

	it('precalentar calcula los registrados de uno en uno, y después nadie espera', async () => {
		/* Un módulo nuevo: sin los cálculos de las otras pruebas, que se quedan colgados. */
		vi.resetModules();
		const m = await import('./calculo-en-fondo');
		const log = vi.spyOn(console, 'log').mockImplementation(() => {});
		const orden: string[] = [];
		let corriendo = 0;
		const lento = (n: string) => async () => {
			corriendo++;
			expect(corriendo).toBe(1);
			orden.push(n);
			await new Promise((r) => setTimeout(r, 5));
			corriendo--;
			return n;
		};
		const a = m.calculoEnFondo('pre-a', 60_000, lento('a'), '');
		const b = m.calculoEnFondo('pre-b', 60_000, lento('b'), '');
		await m.precalentar();
		expect(orden).toEqual(['a', 'b']);
		expect(a.leer()).toBe('a');
		expect(b.leer()).toBe('b');
		log.mockRestore();
	});
});

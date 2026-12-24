// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { puertosLibres, type ContextoElector, type Destino } from './index.ts';

/* Fallo 16 de la prueba global: con ~20 trampas en una IP, proponer un puerto libre. */
const carga = {
	contenedor: {
		imagen: 'x',
		puertos: [
			{ interno: 22, expuesto: '${puerto}', protocolo: 'tcp' as const },
			{ interno: 22, expuesto: '${puerto}', protocolo: 'udp' as const }
		],
		entorno: {}
	}
} as never;
const destino = (hechos: Destino['hechos']) => ({ nombre: 'srv', hechos }) as unknown as Destino;
const contexto = (puertos: number[]) =>
	({
		trampasDelDestino: puertos.map((p, i) => ({
			id: `t${i}`,
			nombre: `t${i}`,
			puertos: [{ puerto: p, protocolo: 'tcp', fijo: false, interno: 22 }]
		}))
	}) as unknown as ContextoElector;

describe('puertosLibres', () => {
	it('no propone nada si el puerto está libre', () => {
		expect(puertosLibres(carga, { puerto: 2222 }, destino({}), contexto([]))).toEqual({});
	});
	it('un puerto bajo ocupado pasa al alternativo', () => {
		expect(puertosLibres(carga, { puerto: 22 }, destino({}), contexto([22]))).toEqual({
			puerto: 8022
		});
	});
	it('salta los que otras trampas ya tienen y el reservado de la consola', () => {
		const d = destino({
			'puertos.reservados': { valor: ['tcp/8443'], fuente: 'consola' }
		} as never);
		expect(puertosLibres(carga, { puerto: 443 }, d, contexto([443, 8444, 8445]))).toEqual({
			puerto: 8446
		});
	});
	it('exige que el protocolo hermano también esté libre', () => {
		const d = destino({ 'puertos.ocupados': { valor: ['udp/2223'], fuente: 'sensor' } } as never);
		expect(puertosLibres(carga, { puerto: 2222 }, d, contexto([2222]))).toEqual({ puerto: 2224 });
	});
});

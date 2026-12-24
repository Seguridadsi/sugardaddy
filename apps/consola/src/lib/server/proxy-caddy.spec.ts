// SPDX-License-Identifier: AGPL-3.0-only
import { beforeEach, describe, expect, it, vi } from 'vitest';

const entorno: Record<string, string | undefined> = {};
vi.mock('#lib/server/entorno.ts', () => ({ env: entorno }));
const resolver = vi.fn();
vi.mock('node:dns/promises', () => ({ lookup: (...a: unknown[]) => resolver(...a) }));

const { extremo, olvidarCaddy, vieneDeCaddy } = await import('./proxy-caddy');

describe('quién puede poner X-Forwarded-For', () => {
	beforeEach(() => {
		olvidarCaddy();
		resolver.mockReset();
		delete entorno.CONSOLA_PROXY;
	});

	it('el otro extremo sale de la conexión, sin ::ffff:', () => {
		expect(extremo({ req: { socket: { remoteAddress: '::ffff:172.18.0.4' } } })).toBe('172.18.0.4');
		expect(extremo(undefined)).toBeNull();
	});

	it('solo la IP del servicio https es Caddy', async () => {
		resolver.mockResolvedValue([{ address: '172.18.0.4', family: 4 }]);
		expect(await vieneDeCaddy('172.18.0.4')).toBe(true);
		expect(await vieneDeCaddy('172.18.0.7')).toBe(false);
		expect(resolver).toHaveBeenCalledWith('https', { all: true });
	});

	it('Caddy recreado con otra IP se reconoce sin esperar a la caché', async () => {
		resolver.mockResolvedValueOnce([{ address: '172.18.0.4', family: 4 }]);
		expect(await vieneDeCaddy('172.18.0.4')).toBe(true);
		resolver.mockResolvedValue([{ address: '172.18.0.9', family: 4 }]);
		expect(await vieneDeCaddy('172.18.0.9')).toBe(true);
	});

	it('si el nombre no se resuelve, nadie es Caddy', async () => {
		resolver.mockRejectedValue(new Error('ENOTFOUND'));
		expect(await vieneDeCaddy('172.18.0.4')).toBe(false);
	});

	it('CONSOLA_PROXY cambia el nombre', async () => {
		entorno.CONSOLA_PROXY = 'proxy';
		resolver.mockResolvedValue([{ address: '10.0.0.2', family: 4 }]);
		expect(await vieneDeCaddy('10.0.0.2')).toBe(true);
		expect(resolver).toHaveBeenCalledWith('proxy', { all: true });
	});
});

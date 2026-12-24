// SPDX-License-Identifier: AGPL-3.0-only
/* Las IP de los destinos propios del cliente (destinos-propios.ts): lo puro, con un DNS falso. */
import { describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: {} }));
vi.mock('$app/env', () => ({ building: true, dev: true }));

const { hostDe, ipsDeDestinos } = await import('./destinos-propios');

describe('destinos propios', () => {
	it('hostDe quita el puerto y los corchetes', () => {
		expect(hostDe('siem.empresa.es:6514')).toBe('siem.empresa.es');
		expect(hostDe('[2001:db8::1]:443')).toBe('2001:db8::1');
		expect(hostDe('10.0.0.1:514')).toBe('10.0.0.1');
	});
	it('las IP tal cual, los nombres resueltos; lo que no resuelve se deja', async () => {
		const resolver = vi.fn(async (h: string) => {
			if (h === 'siem.empresa.es') return ['198.51.99.20', '::ffff:198.51.99.21'];
			throw new Error('ENOTFOUND');
		});
		const ips = await ipsDeDestinos(
			['siem.empresa.es:6514', 'SIEM.empresa.es:443', '203.0.114.9:443', 'no.existe:443'],
			resolver
		);
		expect([...ips].sort()).toEqual(['198.51.99.20', '198.51.99.21', '203.0.114.9']);
		expect(resolver).toHaveBeenCalledTimes(2);
	});
	it('un DNS que no contesta no para nada', async () => {
		vi.useFakeTimers();
		const p = ipsDeDestinos(
			['lento.empresa.es:443', '203.0.114.9:443'],
			() => new Promise(() => {})
		);
		await vi.advanceTimersByTimeAsync(5000);
		expect([...(await p)]).toEqual(['203.0.114.9']);
		vi.useRealTimers();
	});
});

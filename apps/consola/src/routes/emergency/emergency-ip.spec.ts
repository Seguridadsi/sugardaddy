// SPDX-License-Identifier: AGPL-3.0-only
/* /emergency no da 500 si el servidor no sabe la IP del cliente (proxy mal puesto). */
import { describe, expect, it, vi } from 'vitest';

const canjear = vi.fn(async () => ({ ok: false as const, motivo: 'invalido' as const }));
vi.mock('#lib/server/emergencia.ts', () => ({ canjearCodigoEmergencia: canjear }));
vi.mock('#lib/server/auth/sesion.ts', () => ({ abrir: vi.fn() }));

const { actions } = await import('./+page.server.ts');

describe('/emergency sin IP de cliente', () => {
	it('responde 400 limpio y usa una clave compartida para el freno', async () => {
		const form = new FormData();
		form.set('codigo', 'abc');
		const r = (await actions.codigo({
			request: { formData: async () => form },
			cookies: {},
			getClientAddress: () => {
				throw new Error('no address');
			}
		} as never)) as { status: number };
		expect(r.status).toBe(400);
		expect(canjear).toHaveBeenCalledWith('abc', 'sin-ip');
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El alta en la Central pasa por la guarda de destinos: una dirección de metadatos
 * de la nube, de enlace local o reservada no recibe nunca el código de alta, ni
 * por el formulario ni por PANEL_URL. DATABASE_URL (del entorno o de .env); si no
 * hay, se salta. La base no se toca: sin un canal guardado, el alta lo comprueba y
 * se para antes de llamar.
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';

try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* Sin .env: vale el DATABASE_URL del entorno, si lo hay. */
}
const hayBase = !!process.env.DATABASE_URL;

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { darDeAlta, motivoDestinoPanel } = hayBase ? await import('./canal') : ({} as never);
const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { eq } = await import('drizzle-orm');

const CODIGO = 'A'.repeat(32);

describe.skipIf(!hayBase)('alta en la Central: guarda de destinos', () => {
	afterEach(() => vi.restoreAllMocks());

	it.each([
		'https://169.254.169.254',
		'https://169.254.169.254/latest/meta-data',
		'https://[fd00:ec2::254]',
		'https://[::ffff:a9fe:a9fe]',
		'https://[::ffff:169.254.169.254]',
		'https://100.100.100.200',
		'https://0.0.0.0',
		'https://[::]',
		'https://224.0.0.1'
	])('%s: no se llama y se dice por qué', async (panel) => {
		const llamada = vi.spyOn(globalThis, 'fetch');
		const r = await darDeAlta('prueba', panel, CODIGO);
		expect(r).toMatchObject({ ok: false });
		expect(r.motivo).toMatch(/^That Central address cannot be used: /);
		expect(llamada).not.toHaveBeenCalled();
	});

	it('http fuera de la propia máquina no vale (ni se resuelve)', async () => {
		const llamada = vi.spyOn(globalThis, 'fetch');
		const r = await darDeAlta('prueba', 'http://central.ejemplo.invalid', CODIGO);
		expect(r).toMatchObject({
			ok: false,
			motivo: 'That Central address cannot be used: The Central address must use https.'
		});
		expect(llamada).not.toHaveBeenCalled();
	});

	it('una dirección normal sí llega a llamar, sin seguir redirecciones', async () => {
		/* Con un canal ya guardado no se llegaría: se comprueba antes de la guarda. */
		const hay = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'canal'));
		if (hay.length) return;
		const llamada = vi
			.spyOn(globalThis, 'fetch')
			.mockResolvedValue(new Response('{"message":"no"}', { status: 400 }));
		const r = await darDeAlta('prueba', 'https://10.20.30.40', CODIGO);
		expect(r).toMatchObject({ ok: false, motivo: 'Central rejected the enrollment: no' });
		expect(llamada).toHaveBeenCalledTimes(1);
		expect(llamada.mock.calls[0][1]).toMatchObject({ redirect: 'manual' });
	});

	it('motivoDestinoPanel: localhost con http solo en desarrollo, y https privado vale', async () => {
		expect(await motivoDestinoPanel('http://localhost:5173')).toBeNull();
		expect(await motivoDestinoPanel('https://192.168.1.10')).toBeNull();
		expect(await motivoDestinoPanel('https://user:pass@192.168.1.10')).toMatch(/must use https/);
	});
});

/*
 * Hallazgo 1 de la auditoría de código del 2026-11-27 (ZC-3): un solo
 * administrador apagaba la separación de credenciales del perfil bancario, o
 * la rodeaba cambiando las palabras de alerta (que buscan en las contraseñas
 * capturadas). Contra una base de verdad (DATABASE_URL de .env); si no hay, se salta.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest';

try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* sin .env */
}
const hayBase = !!process.env.DATABASE_URL;
vi.mock('$env/dynamic/private', () => ({ env: process.env }));
vi.mock('$app/environment', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const banca = hayBase ? await import('./banca') : ({} as never);
const ruta = hayBase ? await import('../../routes/settings/+page.server') : null;
const { eq, inArray, like } = await import('drizzle-orm');
const { borrarAuditoriaDePrueba } = hayBase
	? await import('./db/pruebas-auditoria')
	: ({} as never);

const P = 'zz-separacion';
const CLAVES = ['separacion-credenciales', 'separacion-credenciales.apagar'];

async function palabras(roles: string[], texto: string) {
	const f = new FormData();
	f.append('palabras', texto);
	try {
		return await (ruta!.actions as Record<string, (e: unknown) => Promise<unknown>>).palabras({
			request: new Request('http://consola/settings', { method: 'POST', body: f }),
			locals: { usuario: { nombre: P, correo: `${P}@ejemplo.com`, roles }, modoDesarrollo: false }
		});
	} catch (e) {
		return e;
	}
}

describe.skipIf(!hayBase)('separación de credenciales: lo deciden dos personas', () => {
	beforeEach(async () => {
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, CLAVES));
	});
	afterAll(async () => {
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, [...CLAVES, 'detonadores']));
		await borrarAuditoriaDePrueba(db, like(s.auditoria.quien, `${P}%`));
	});

	it('un administrador solo no la apaga: otro tiene que confirmarlo', async () => {
		await banca.fijarSeparacion(`${P}-ana@ejemplo.com`, true);
		expect(await banca.apagarSeparacion(`${P}-ana@ejemplo.com`)).toBe('pedida');
		expect(await banca.separacionCredenciales(0)).toBe(true);
		/* La misma persona (sin distinguir mayúsculas) no confirma su petición. */
		expect(await banca.apagarSeparacion(`${P}-ANA@ejemplo.com`)).toBe('esperando-a-otra');
		expect(await banca.separacionCredenciales(0)).toBe(true);
		expect((await banca.estadoBanca()).apagarPedida?.por).toBe(`${P}-ana@ejemplo.com`);
		expect(await banca.apagarSeparacion(`${P}-luis@ejemplo.com`)).toBe('apagada');
		expect(await banca.separacionCredenciales(0)).toBe(false);
		expect(await banca.peticionApagarSeparacion()).toBeNull();
	});

	it('una petición caducada no vale, y encenderla la anula', async () => {
		await banca.fijarSeparacion(`${P}-ana@ejemplo.com`, true);
		await db.insert(s.ajustes).values({
			clave: 'separacion-credenciales.apagar',
			valor: {
				por: `${P}-ana@ejemplo.com`,
				cuando: new Date(Date.now() - banca.PLAZO_APAGAR_MS - 1000).toISOString()
			}
		});
		/* Caducada: lo de otra persona vuelve a ser una petición, no una confirmación. */
		expect(await banca.apagarSeparacion(`${P}-luis@ejemplo.com`)).toBe('pedida');
		expect(await banca.separacionCredenciales(0)).toBe(true);
		await banca.fijarSeparacion(`${P}-luis@ejemplo.com`, true);
		expect(await banca.peticionApagarSeparacion()).toBeNull();
	});

	it('con la separación encendida, un administrador no cambia las palabras de alerta', async () => {
		await banca.fijarSeparacion(`${P}-ana@ejemplo.com`, true);
		expect(await palabras(['admin'], 'acmebank')).toMatchObject({ status: 403 });
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'detonadores'));
		expect(JSON.stringify(f?.valor ?? [])).not.toContain('acmebank');
		await banca.fijarSeparacion(`${P}-ana@ejemplo.com`, false);
		expect(await palabras(['admin'], 'acmebank')).toMatchObject({ mensaje: expect.any(String) });
	});
});

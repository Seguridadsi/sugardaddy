/*
 * Hallazgo 1 de la auditoría de código del 2026-11-27 (ZC-3), la parte de
 * usuarios: con la separación de credenciales encendida, un solo administrador
 * no da el rol `credenciales` (al crear o al cambiar roles) ni toma la cuenta de
 * quien lo tiene restableciéndole la contraseña. Contra una base de verdad
 * (DATABASE_URL de .env); si no hay, se salta.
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
process.env.LOGIN_LOCAL = '1';
const hayBase = !!process.env.DATABASE_URL;
vi.mock('$env/dynamic/private', () => ({ env: process.env }));
vi.mock('$app/environment', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const banca = hayBase ? await import('./banca') : ({} as never);
const ruta = hayBase ? await import('../../routes/users/+page.server') : null;
const { inArray, like } = await import('drizzle-orm');
const { borrarAuditoriaDePrueba } = hayBase
	? await import('./db/pruebas-auditoria')
	: ({} as never);

const P = 'zz-rolcred';
const ANA = `${P}-ana@ejemplo.com`;
const LUIS = `${P}-luis@ejemplo.com`;

type Accion = (e: unknown) => Promise<unknown>;
async function accion(nombre: string, correo: string, campos: [string, string][]) {
	const f = new FormData();
	for (const [k, v] of campos) f.append(k, v);
	return (ruta!.actions as Record<string, Accion>)[nombre]({
		request: new Request('http://consola/users', { method: 'POST', body: f }),
		locals: {
			usuario: { oid: `local:${correo}`, nombre: correo, correo, roles: ['admin'] },
			modoDesarrollo: false
		}
	}) as Promise<{ mensaje?: string; status?: number }>;
}
const usuario = async (nombre: string) =>
	(await db.select().from(s.usuariosLocales)).find((u) => u.usuario === nombre)!;

async function limpiar() {
	await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.usuario, `${P}%`));
	await db
		.delete(s.ajustes)
		.where(inArray(s.ajustes.clave, ['separacion-credenciales', 'separacion-credenciales.apagar']));
	await db.delete(s.ajustes).where(like(s.ajustes.clave, 'separacion-credenciales.dar:%'));
	/* La separación se guarda en memoria unos segundos: así se olvida. */
	await banca.fijarSeparacion(ANA, false);
}

describe.skipIf(!hayBase)('rol credenciales con la separación encendida', () => {
	beforeEach(limpiar);
	afterAll(async () => {
		await limpiar();
		await borrarAuditoriaDePrueba(db, like(s.auditoria.quien, `${P}%`));
	});

	const crear = (quien: string, nombre: string, roles: string[]) =>
		accion('crear', quien, [
			['usuario', nombre],
			['nombre', nombre],
			['correo', `${nombre}@ejemplo.com`],
			['clave', 'una-clave-bien-larga'],
			...roles.map((r): [string, string] => ['rol', r])
		]);

	it('crear un usuario con el rol: se crea sin él hasta que otro administrador lo confirma', async () => {
		await banca.fijarSeparacion(ANA, true);
		const r = await crear(ANA, `${P}-x`, ['credenciales']);
		expect(r.mensaje).toMatch(/Another administrator/);
		const x = await usuario(`${P}-x`);
		expect(x.roles).toEqual(['lector']);
		/* La misma persona no lo confirma. */
		const misma = await accion('roles', ANA, [
			['id', x.id],
			['rol', 'lector'],
			['rol', 'credenciales']
		]);
		expect(misma.mensaje).toMatch(/You requested/);
		expect((await usuario(`${P}-x`)).roles).toEqual(['lector']);
		/* Otra sí. */
		const otra = await accion('roles', LUIS, [
			['id', x.id],
			['rol', 'lector'],
			['rol', 'credenciales']
		]);
		expect(otra.mensaje).toBe('Roles updated.');
		expect((await usuario(`${P}-x`)).roles.sort()).toEqual(['credenciales', 'lector']);
		expect((await banca.peticionesDarCredenciales()).has(x.id)).toBe(false);
	});

	it('dar el rol a quien no lo tiene, y restablecer a quien lo tiene se lo quita', async () => {
		await crear(ANA, `${P}-y`, ['lector', 'credenciales']);
		await banca.fijarSeparacion(ANA, true);
		const y = await usuario(`${P}-y`);
		expect(y.roles.sort()).toEqual(['credenciales', 'lector']);
		/* Ana sabría la contraseña nueva: sin el rol. */
		const r = await accion('restablecer', ANA, [
			['id', y.id],
			['clave', 'otra-clave-bien-larga']
		]);
		expect(r.mensaje).toMatch(/Credential viewer role was removed/);
		expect((await usuario(`${P}-y`)).roles).toEqual(['lector']);
		/* Y volver a dárselo ella sola no vale. */
		const d = await accion('roles', ANA, [
			['id', y.id],
			['rol', 'lector'],
			['rol', 'credenciales']
		]);
		expect(d.mensaje).toMatch(/Another administrator/);
		expect((await usuario(`${P}-y`)).roles).toEqual(['lector']);
	});

	it('con la separación apagada, todo como antes', async () => {
		await crear(ANA, `${P}-z`, ['credenciales']);
		const z = await usuario(`${P}-z`);
		expect(z.roles).toEqual(['credenciales']);
		await accion('restablecer', ANA, [
			['id', z.id],
			['clave', 'otra-clave-bien-larga']
		]);
		expect((await usuario(`${P}-z`)).roles).toEqual(['credenciales']);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El login local contra una base de datos de verdad: alta, entrada, freno a la
 * fuerza bruta, restablecimiento, cambio por reto y las guardas de «último
 * administrador». DATABASE_URL (del entorno o de .env); si no hay, se salta.
 * Todo lleva el prefijo zz-auth y se limpia al final.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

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

const { db, schema: s } = hayBase ? await import('../db') : ({} as never);
const local = hayBase ? await import('./local') : ({} as never);
const { eq, like } = await import('drizzle-orm');

const P = 'zz-auth';
const clave1 = 'contraseña muy larga uno';
const clave2 = 'otra contraseña larga dos';

async function limpiar() {
	await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.usuario, `${P}%`));
}

describe.skipIf(!hayBase)('login local contra base de datos', () => {
	beforeAll(limpiar);
	afterAll(async () => {
		if (!process.env.CONSERVAR) await limpiar();
	});

	it('alta: crea, rechaza el duplicado, el usuario inválido y la clave corta', async () => {
		const r = await local.crear('tester', {
			usuario: `${P}-ana`,
			nombre: 'Ana',
			correo: 'ana@ejemplo.com',
			roles: ['operador'],
			clave: clave1
		});
		expect(r.ok).toBe(true);

		expect(
			(
				await local.crear('tester', {
					usuario: `${P}-ANA`,
					nombre: '',
					correo: 'x@ejemplo.com',
					roles: ['operador'],
					clave: clave1
				})
			).ok
		).toBe(false); // duplicado (se normaliza a minúsculas)
		expect(
			(
				await local.crear('tester', {
					usuario: 'x',
					nombre: '',
					correo: 'x@ejemplo.com',
					roles: ['operador'],
					clave: clave1
				})
			).ok
		).toBe(false); // usuario inválido
		expect(
			(
				await local.crear('tester', {
					usuario: `${P}-corta`,
					nombre: '',
					correo: 'x@ejemplo.com',
					roles: ['operador'],
					clave: 'corta'
				})
			).ok
		).toBe(false); // clave corta
	});

	it('entrada: acierta (y pide cambiar la primera vez) y falla con clave mala', async () => {
		const ok = await local.verificar(`${P}-ana`, clave1);
		expect(ok.ok).toBe(true);
		if (ok.ok) {
			expect(ok.debeCambiar).toBe(true);
			expect(ok.identidad.oid.startsWith('local:')).toBe(true);
			expect(ok.identidad.roles).toEqual(['operador']);
			expect(ok.identidad.soporte).toBe(false);
		}
		const mal = await local.verificar(`${P}-ana`, 'lo que sea');
		expect(mal.ok).toBe(false);
		if (!mal.ok) expect(mal.motivo).toBe('credenciales');

		const noExiste = await local.verificar(`${P}-nadie`, 'x');
		expect(noExiste.ok).toBe(false);
	});

	it('freno a la fuerza bruta: tras varios fallos bloquea aunque la clave sea correcta', async () => {
		await local.crear('tester', {
			usuario: `${P}-bruto`,
			nombre: 'B',
			correo: 'b@ejemplo.com',
			roles: ['lector'],
			clave: clave1
		});
		for (let i = 0; i < 5; i++) await local.verificar(`${P}-bruto`, 'mala');
		const r = await local.verificar(`${P}-bruto`, clave1); // correcta, pero ya bloqueado
		expect(r.ok).toBe(false);
		if (!r.ok) expect(r.motivo).toBe('bloqueado');
	});

	it('un usuario bloqueado tarda como uno que no existe: el reloj no dice cuál existe', async () => {
		await local.crear('tester', {
			usuario: `${P}-reloj`,
			nombre: 'R',
			correo: 'r@ejemplo.com',
			roles: ['lector'],
			clave: clave1
		});
		for (let i = 0; i < 5; i++) await local.verificar(`${P}-reloj`, 'mala');
		const mediana = async (usuario: string) => {
			const t: number[] = [];
			for (let i = 0; i < 5; i++) {
				const d = performance.now();
				await local.verificar(usuario, 'mala');
				t.push(performance.now() - d);
			}
			return t.sort((a, b) => a - b)[2];
		};
		const bloqueado = await mediana(`${P}-reloj`);
		const desconocido = await mediana(`${P}-no-existe`);
		/* Sin el scrypt de descarte, el bloqueado tardaba una consulta (unos ms) frente a decenas. */
		expect(desconocido).toBeGreaterThan(10);
		expect(bloqueado).toBeGreaterThan(desconocido * 0.6);
	});

	it('en paralelo, el freno no se diluye: como mucho cinco miran la contraseña', async () => {
		await local.crear('tester', {
			usuario: `${P}-paralelo`,
			nombre: 'P',
			correo: 'p@ejemplo.com',
			roles: ['lector'],
			clave: clave1
		});
		const r = await Promise.all(
			Array.from({ length: 30 }, () => local.verificar(`${P}-paralelo`, 'mala'))
		);
		const miradas = r.filter((x) => !x.ok && x.motivo === 'credenciales').length;
		expect(miradas).toBeLessThanOrEqual(5);
		expect(r.filter((x) => !x.ok && x.motivo === 'bloqueado').length).toBe(30 - miradas);
		const buena = await local.verificar(`${P}-paralelo`, clave1);
		expect(buena.ok).toBe(false);
	});

	it('con miles de fallos el bloqueo sigue topado y vuelve a dejar entrar', async () => {
		await local.crear('tester', {
			usuario: `${P}-miles`,
			nombre: 'M',
			correo: 'm@ejemplo.com',
			roles: ['lector'],
			clave: clave1
		});
		/* Un adivinador lento durante semanas: el exponente ya no desborda. */
		await db
			.update(s.usuariosLocales)
			.set({ intentosFallidos: 5000, bloqueadoHasta: null })
			.where(eq(s.usuariosLocales.usuario, `${P}-miles`));
		const mala = await local.verificar(`${P}-miles`, 'mala');
		expect(mala).toMatchObject({ ok: false, motivo: 'credenciales' });
		const [u] = await db
			.select()
			.from(s.usuariosLocales)
			.where(eq(s.usuariosLocales.usuario, `${P}-miles`));
		expect(u.bloqueadoHasta!.getTime() - Date.now()).toBeLessThanOrEqual(15 * 60_000 + 1000);
		/* Pasado el bloqueo, la contraseña buena entra. */
		await db
			.update(s.usuariosLocales)
			.set({ bloqueadoHasta: new Date(Date.now() - 1000) })
			.where(eq(s.usuariosLocales.usuario, `${P}-miles`));
		expect((await local.verificar(`${P}-miles`, clave1)).ok).toBe(true);
	});

	it('claveCorrecta: solo la contraseña de ahora del usuario', async () => {
		const c = await local.crear('tester', {
			usuario: `${P}-correo`,
			nombre: 'C',
			correo: 'c@ejemplo.com',
			roles: ['lector'],
			clave: clave1
		});
		if (!c.ok) throw new Error(c.error);
		expect(await local.claveCorrecta(c.id, clave1)).toBe(true);
		expect(await local.claveCorrecta(c.id, 'otra')).toBe(false);
		expect(await local.claveCorrecta('no-existe', clave1)).toBe(false);
		/* Con una sesión no se adivina sin límite: gasta intentos como la entrada. */
		for (let i = 0; i < 5; i++) await local.claveCorrecta(c.id, 'mala');
		expect(await local.claveCorrecta(c.id, clave1)).toBe(false);
		const r = await local.verificar(`${P}-correo`, clave1);
		expect(r).toMatchObject({ ok: false, motivo: 'bloqueado' });
	});

	it('restablecer: deja entrar con la nueva, pide cambiarla y quita el bloqueo', async () => {
		const [u] = await db
			.select({ id: s.usuariosLocales.id })
			.from(s.usuariosLocales)
			.where(like(s.usuariosLocales.usuario, `${P}-bruto`));
		expect((await local.restablecer('tester', u.id, clave2)).ok).toBe(true);
		const r = await local.verificar(`${P}-bruto`, clave2); // ya no bloqueado
		expect(r.ok).toBe(true);
		if (r.ok) expect(r.debeCambiar).toBe(true);
	});

	it('cambio por reto: cambia la clave y deja de pedir el cambio', async () => {
		const [u] = await db
			.select({ id: s.usuariosLocales.id })
			.from(s.usuariosLocales)
			.where(like(s.usuariosLocales.usuario, `${P}-ana`));
		const reto = local.abrirRetoCambio(u.id);
		expect(local.retoCambio(reto)).toBe(u.id);
		const r = await local.cambiarClave(u.id, clave2);
		expect(r.ok).toBe(true);
		const entra = await local.verificar(`${P}-ana`, clave2);
		expect(entra.ok).toBe(true);
		if (entra.ok) expect(entra.debeCambiar).toBe(false);
	});

	it('guardas de administrador: no deja quedarse sin ningún admin local', async () => {
		await local.crear('tester', {
			usuario: `${P}-jefe`,
			nombre: 'Jefe',
			correo: 'j@ejemplo.com',
			roles: ['admin'],
			clave: clave1
		});
		const [jefe] = await db
			.select({ id: s.usuariosLocales.id })
			.from(s.usuariosLocales)
			.where(like(s.usuariosLocales.usuario, `${P}-jefe`));

		/* Es el único admin: ni quitarle admin ni retirarlo. */
		expect((await local.fijarRoles('tester', jefe.id, ['operador'])).ok).toBe(false);
		expect((await local.retirar('tester', jefe.id)).ok).toBe(false);

		/* Con un segundo admin, ya sí se puede degradar al primero. */
		await local.crear('tester', {
			usuario: `${P}-jefe2`,
			nombre: 'Jefa dos',
			correo: 'j2@ejemplo.com',
			roles: ['admin'],
			clave: clave1
		});
		expect((await local.fijarRoles('tester', jefe.id, ['operador'])).ok).toBe(true);
	});

	it('retirar a un usuario se lleva su zona horaria', async () => {
		const c = await local.crear('tester', {
			usuario: `${P}-viajero`,
			nombre: 'Viajero',
			correo: 'viajero@ejemplo.com',
			roles: ['operador'],
			clave: clave1
		});
		const oid = `local:${c.ok ? c.id : ''}`;
		await db.insert(s.preferenciasUsuario).values({ oid, zonaHoraria: 'Asia/Tokyo' });
		expect((await local.retirar('tester', c.ok ? c.id : '')).ok).toBe(true);
		expect(
			await db.select().from(s.preferenciasUsuario).where(eq(s.preferenciasUsuario.oid, oid))
		).toEqual([]);
	});

	it('autogestión: el usuario cambia su propio nombre y su propia contraseña', async () => {
		const c = await local.crear('tester', {
			usuario: `${P}-yo`,
			nombre: 'Yo',
			correo: 'yo@ejemplo.com',
			roles: ['operador'],
			clave: clave1
		});
		expect(c.ok).toBe(true);
		const id = c.ok ? c.id : '';

		/* Nombre: cambia (y recorta); vacío se rechaza. */
		const n = await local.cambiarNombrePropio('yo@ejemplo.com', id, '  Yo Mismo  ');
		expect(n.ok).toBe(true);
		if (n.ok) expect(n.nombre).toBe('Yo Mismo');
		expect((await local.cambiarNombrePropio('yo@ejemplo.com', id, '   ')).ok).toBe(false);

		/* Contraseña: rechaza la actual incorrecta, la corta y la igual a la actual. */
		expect(
			(await local.cambiarClavePropia('yo@ejemplo.com', id, 'no es la actual larga', clave2)).ok
		).toBe(false);
		expect((await local.cambiarClavePropia('yo@ejemplo.com', id, clave1, 'corta')).ok).toBe(false);
		expect((await local.cambiarClavePropia('yo@ejemplo.com', id, clave1, clave1)).ok).toBe(false);

		/* Con la actual correcta, cambia: la nueva entra y la vieja ya no. */
		expect((await local.cambiarClavePropia('yo@ejemplo.com', id, clave1, clave2)).ok).toBe(true);
		expect((await local.verificar(`${P}-yo`, clave2)).ok).toBe(true);
		expect((await local.verificar(`${P}-yo`, clave1)).ok).toBe(false);
	});

	it('correo de recuperación: el alta lo exige y el que no vale se pide al entrar', async () => {
		const sinCorreo = await local.crear('tester', {
			usuario: `${P}-sincorreo`,
			nombre: '',
			correo: 'admin@local',
			roles: ['operador'],
			clave: clave1
		});
		expect(sinCorreo.ok).toBe(false);

		const c = await local.crear('tester', {
			usuario: `${P}-co`,
			nombre: 'Co',
			correo: 'co@ejemplo.com',
			roles: ['admin'],
			clave: clave1
		});
		expect(c.ok).toBe(true);
		const id = c.ok ? c.id : '';

		/* Como el primer administrador del instalador: correo de relleno. */
		await db
			.update(s.usuariosLocales)
			.set({ correo: 'admin@local' })
			.where(eq(s.usuariosLocales.id, id));
		const r = await local.verificar(`${P}-co`, clave1);
		expect(r.ok && r.pideCorreo).toBe(true);
		expect(await local.pendientesAlEntrar(id)).toMatchObject({ clave: true, correo: true });

		expect((await local.cambiarCorreo('tester', id, 'esto no es un correo')).ok).toBe(false);
		const ok = await local.cambiarCorreo('tester', id, '  co2@ejemplo.com ');
		expect(ok.ok && ok.identidad.correo).toBe('co2@ejemplo.com');
		expect(await local.pendientesAlEntrar(id)).toMatchObject({ clave: true, correo: false });
	});
});

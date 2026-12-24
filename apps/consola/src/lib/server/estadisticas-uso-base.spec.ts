// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las estadísticas de uso anónimas (estadisticas-uso.ts) contra la base de verdad y un panel
 * de mentira: lo que sale es exactamente el identificador, la versión, la edición y los
 * pasos; sin red no lanza; apagadas (en la consola o en el .env) no sale nada; y una vez al día.
 * DATABASE_URL (del entorno o de .env); si no hay, se salta. Prefijo zz-eu.
 */
import { readFileSync } from 'node:fs';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from './db/pruebas-auditoria';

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
const edicion = vi.hoisted(() => ({ community: true }));
vi.mock('./edicion', () => ({ esCommunity: () => edicion.community }));

const QUIEN = 'zz-eu@prueba';
const SENSOR = 'zz-eu-sensor';

describe.skipIf(!hayBase)('estadísticas de uso', async () => {
	const { db, schema: s } = await import('./db');
	const { eq, inArray } = await import('drizzle-orm');
	const { enviarEstadisticas, estadoEstadisticas, guardarEstadisticas } =
		await import('./estadisticas-uso');

	let cuerpos: { url: string; cuerpo: Record<string, unknown> }[] = [];
	let respuesta: () => Response | Promise<Response> = () => new Response(null, { status: 204 });
	const panel = async (url: string | URL | Request, init?: RequestInit) => {
		cuerpos.push({ url: String(url), cuerpo: JSON.parse(String(init?.body ?? '{}')) });
		return respuesta();
	};
	const limpiar = async () => {
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, ['estadisticas-uso', 'canal']));
		await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
		await borrarAuditoriaDePrueba(db, eq(s.auditoria.quien, QUIEN));
	};

	beforeEach(async () => {
		await limpiar();
		edicion.community = true;
		delete process.env.ESTADISTICAS_USO;
		cuerpos = [];
		respuesta = () => new Response(null, { status: 204 });
		vi.stubGlobal('fetch', panel);
	});
	afterEach(() => vi.unstubAllGlobals());
	afterAll(async () => {
		delete process.env.ESTADISTICAS_USO;
		await limpiar();
	});

	it('manda solo el identificador, la versión, la edición y los pasos', async () => {
		await db.insert(s.sensores).values({ id: SENSOR, nombre: 'Sede de Bilbao', claveHash: 'x' });
		expect(await enviarEstadisticas()).toBe('enviado');
		expect(cuerpos).toHaveLength(1);
		const { url, cuerpo } = cuerpos[0];
		expect(new URL(url).pathname).toBe('/api/registro/embudo');
		expect(Object.keys(cuerpo).sort()).toEqual(['edicion', 'instalacion', 'pasos', 'version']);
		expect(cuerpo.edicion).toBe('community');
		expect(cuerpo.instalacion).toMatch(/^[0-9a-f-]{36}$/);
		expect(cuerpo.version).toMatch(/^\d+\.\d+\.\d+/);
		const pasos = cuerpo.pasos as Record<string, string>;
		expect(
			Object.keys(pasos).every((k) => /^(instalado|trampa|registro|sede|integracion)$/.test(k))
		).toBe(true);
		for (const d of Object.values(pasos)) expect(d).toMatch(/^\d{4}-\d{2}-\d{2}$/);
		expect(pasos.instalado).toBeDefined();
		/* Nada del nodo: ni su nombre, ni el de un sensor. */
		expect(JSON.stringify(cuerpo)).not.toContain('Bilbao');
		expect(JSON.stringify(cuerpo)).not.toContain(SENSOR);
		/* El identificador no cambia de un envío a otro. */
		const id = cuerpo.instalacion;
		expect(await enviarEstadisticas(Date.now(), true)).toBe('enviado');
		expect(cuerpos[1].cuerpo.instalacion).toBe(id);
	});

	it('una vez al día', async () => {
		const t = Date.now();
		expect(await enviarEstadisticas(t)).toBe('enviado');
		expect(await enviarEstadisticas(t + 3600_000)).toBe('no-toca');
		expect(await enviarEstadisticas(t + 21 * 3600_000)).toBe('enviado');
		expect(cuerpos).toHaveLength(2);
	});

	it('sin red o con el panel fallando, no lanza ni apunta el envío', async () => {
		respuesta = () => {
			throw new TypeError('fetch failed');
		};
		expect(await enviarEstadisticas()).toBe('sin-conexion');
		respuesta = () => new Response('{}', { status: 500 });
		expect(await enviarEstadisticas()).toBe('rechazado');
		expect((await estadoEstadisticas())?.enviado).toBeNull();
	});

	it('apagadas en la consola no sale nada, y queda en la auditoría', async () => {
		await guardarEstadisticas(QUIEN, false);
		expect(await enviarEstadisticas(Date.now(), true)).toBe('apagado');
		expect(cuerpos).toHaveLength(0);
		expect((await estadoEstadisticas())?.activo).toBe(false);
		const [a] = await db.select().from(s.auditoria).where(eq(s.auditoria.quien, QUIEN));
		expect(a?.accion).toBe('usage statistics turned off');
	});

	it('con ESTADISTICAS_USO=no en el .env no sale nada', async () => {
		process.env.ESTADISTICAS_USO = 'no';
		expect(await enviarEstadisticas(Date.now(), true)).toBe('apagado');
		expect(cuerpos).toHaveLength(0);
		expect(await estadoEstadisticas()).toMatchObject({ apagadoEnEnv: true, activo: false });
	});

	it('en Cloud no sale nada ni se enseña', async () => {
		edicion.community = false;
		expect(await enviarEstadisticas(Date.now(), true)).toBe('apagado');
		expect(await estadoEstadisticas()).toBeNull();
		expect(cuerpos).toHaveLength(0);
	});
});

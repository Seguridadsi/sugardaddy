// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Barrido de PERMISOS de toda la API /api/v1, ruta por ruta (cada +server.ts y cada método que
 * exporta), contra la base de .env: sin token todo es 401 (salvo el canje del código de
 * emparejar, que existe para quien aún no lo tiene); con un token de solo lectura, cada ruta que
 * escribe es 403 «insufficient_scope» y ninguna lectura es 401 ni 403. Una ruta nueva entra aquí
 * sola (import.meta.glob): si alguien la deja abierta o sin alcance, esta prueba falla.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from '../db/pruebas-auditoria';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

type Manejador = (e: never) => Promise<Response> | Response;
const rutas = import.meta.glob<Record<string, Manejador>>('../../../routes/api/v1/**/+server.ts');
const METODOS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
/* Públicas a propósito: el canje de emparejar (sin token) y el comodín que contesta 404. */
const SIN_TOKEN = ['/mobile/pairing/claim/', '/[...resto]/'];
/* Con su propia credencial (sdioc_ + firma): un token de la API (sdapi_) no vale, ni de lectura ni de escritura. */
const PROPIA = ['/iocs/'];
/* POST de alcance «read»: valida sin guardar nada (deployments/validate, como draft_deployment del MCP). */
const POST_DE_LECTURA = ['/deployments/validate/'];

describe.skipIf(!process.env.DATABASE_URL)('API v1: permisos ruta por ruta', async () => {
	process.env.LOGIN_LOCAL = '1';
	const { db, schema: s } = await import('../db');
	const { like, or } = await import('drizzle-orm');
	const { crearToken, frenoToken, frenoFallos, frenoEscritura } = await import('./tokens');

	const P = 'zz-apirutas';
	const admin = { nombre: 'Rutas', correo: `${P}@prueba`, oid: `local:${P}`, roles: ['admin'] };
	let lectura = '';

	const limpiar = async () => {
		await db.delete(s.peticionesApi).where(like(s.peticionesApi.tokenNombre, `${P}%`));
		await db.delete(s.tokensApi).where(like(s.tokensApi.nombre, `${P}%`));
		await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.id, `${P}%`));
		const { like: l } = await import('drizzle-orm');
		await borrarAuditoriaDePrueba(db, or(l(s.auditoria.quien, `%${P}%`)));
	};
	beforeAll(async () => {
		await limpiar();
		await db.insert(s.usuariosLocales).values({
			id: P,
			usuario: P,
			nombre: P,
			correo: admin.correo,
			claveHash: 'x',
			roles: ['admin'],
			creadaPor: 'prueba'
		});
		const r = await crearToken(admin, { nombre: `${P}-lectura`, caducaDias: 30, escribir: false });
		if (!r.ok) throw new Error(r.error);
		lectura = r.token;
	});
	beforeEach(() => {
		frenoToken.olvidar();
		frenoFallos.olvidar();
		frenoEscritura.olvidar();
	});
	afterAll(limpiar);

	const llamar = async (ruta: string, h: Manejador, metodo: string, token: string | null) => {
		/* Los intentos fallidos de una ruta no deben frenar a las siguientes. */
		frenoFallos.olvidar();
		frenoToken.olvidar();
		frenoEscritura.olvidar();
		/* [id] -> un identificador que no existe, [ip] -> una IP de documentación. */
		const camino = ruta
			.replace(/^.*routes\/api\/v1/, '/api/v1')
			.replace('/+server.ts', '')
			.replace('[ip]', '203.0.113.1')
			.replace(/\[id\]/g, 'zz-no-existe')
			.replace('/[...resto]', '/zz/no/existe');
		const url = new URL(`https://nodo.prueba${camino}`);
		const params: Record<string, string> = { id: 'zz-no-existe', ip: '203.0.113.1', resto: 'zz' };
		const request = new Request(url, {
			method: metodo,
			headers: {
				...(token ? { authorization: `Bearer ${token}` } : {}),
				'content-type': 'application/json'
			},
			body: metodo === 'GET' || metodo === 'DELETE' ? undefined : '{}'
		});
		const r = await h({ request, url, params, getClientAddress: () => '198.51.100.9' } as never);
		return r.status;
	};

	it('hay rutas que barrer', () => {
		/* Community lleva menos rutas (15 y 2 escrituras): el suelo es el suyo. */
		expect(Object.keys(rutas).length).toBeGreaterThan(10);
	});

	it('sin token, cada método de cada ruta es 401 (salvo las públicas a propósito)', async () => {
		const fallos: string[] = [];
		for (const [ruta, cargar] of Object.entries(rutas)) {
			const mod = await cargar();
			if (SIN_TOKEN.some((p) => ruta.includes(p))) continue;
			for (const m of METODOS) {
				if (typeof mod[m] !== 'function') continue;
				const estado = await llamar(ruta, mod[m], m, null);
				if (estado !== 401) fallos.push(`${m} ${ruta} -> ${estado}`);
			}
		}
		expect(fallos).toEqual([]);
	});

	it('con un token de solo lectura, escribir es 403 y leer no es 401 ni 403', async () => {
		const fallos: string[] = [];
		let escrituras = 0;
		let lecturas = 0;
		for (const [ruta, cargar] of Object.entries(rutas)) {
			const mod = await cargar();
			if (SIN_TOKEN.some((p) => ruta.includes(p))) continue;
			for (const m of METODOS) {
				if (typeof mod[m] !== 'function') continue;
				/* DELETE /mobile/pairing corta el token que llama: no se llama con el de la prueba. */
				if (ruta.includes('/mobile/pairing/')) continue;
				const estado = await llamar(ruta, mod[m], m, lectura);
				if (PROPIA.some((p) => ruta.includes(p))) {
					if (estado !== 401) fallos.push(`${m} ${ruta} -> ${estado} (un token de la API no vale)`);
					continue;
				}
				if (m === 'GET' || POST_DE_LECTURA.some((p) => ruta.includes(p))) {
					lecturas++;
					if (estado === 401 || estado === 403 || estado >= 500)
						fallos.push(`${m} ${ruta} -> ${estado}`);
					continue;
				}
				escrituras++;
				if (estado !== 403) fallos.push(`${m} ${ruta} -> ${estado} (se esperaba 403)`);
			}
		}
		expect(fallos).toEqual([]);
		expect(escrituras).toBeGreaterThanOrEqual(2);
		expect(lecturas).toBeGreaterThanOrEqual(8);
	});
});

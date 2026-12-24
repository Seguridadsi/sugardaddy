// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Inventario y salud de sensores para una integración de solo lectura (Purple Team), contra la
 * base de .env: token.allowed_tools en el índice igual que tools/list del MCP, una cuenta de
 * servicio limitada a las dos herramientas de sensores, otra solo con la lista y otra revocada,
 * y los estados online, degraded, offline y retired, la compatibilidad desconocida y un nodo
 * sin sensores.
 *
 * Solo usa lo que tienen las dos ediciones (sensores, cuentas de servicio, MCP): Community la
 * pasa también, con su lista de herramientas recortada.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from '../db/pruebas-auditoria';
import { VERSION_MINIMA_AGENTE } from '../../compatibilidad';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));
/* Envuelta, para simular un nodo sin sensores en una base que comparten otras pruebas. */
vi.mock('../gestion', async (original) => {
	const m = await original<typeof import('../gestion')>();
	return { ...m, sensores: vi.fn(m.sensores) };
});

describe.skipIf(!process.env.DATABASE_URL)(
	'inventario de sensores para una integración',
	async () => {
		process.env.LOGIN_LOCAL = '1';
		const { db, schema: s } = await import('../db');
		const { eq, like, or } = await import('drizzle-orm');
		const { crearCuentaServicio, revocarToken, frenoToken, frenoFallos } = await import('./tokens');
		const { HERRAMIENTAS_LEER, HERRAMIENTAS_SOLO_API } = await import('./herramientas');
		const { volcarUso } = await import('./uso-api');
		const gestion = await import('../gestion');
		const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
		const { StreamableHTTPClientTransport } =
			await import('@modelcontextprotocol/sdk/client/streamableHttp.js');
		const rutaIndice = await import('../../../routes/api/v1/+server');
		const rutaSensores = await import('../../../routes/api/v1/sensors/+server');
		const rutaSensor = await import('../../../routes/api/v1/sensors/[id]/+server');
		const rutaMcp = await import('../../../routes/api/mcp/+server');

		const P = 'zz-inventario';
		const ADMIN = `${P}-admin`;
		const admin = {
			nombre: 'Inventario Admin',
			correo: `${P}@prueba`,
			oid: `local:${ADMIN}`,
			roles: ['admin']
		};
		const EN_LINEA = `${P}-online`;
		const DEGRADADO = `${P}-degraded`;
		const SIN_LATIDO = `${P}-offline`;
		const RETIRADO = `${P}-retired`;
		const SIN_VERSION = `${P}-dev`;

		const limpiar = async () => {
			await db.delete(s.tokensApi).where(like(s.tokensApi.nombre, `${P}%`));
			await db.delete(s.sensores).where(like(s.sensores.id, `${P}%`));
			await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.id, `${P}%`));
			await borrarAuditoriaDePrueba(
				db,
				or(eq(s.auditoria.quien, admin.correo), like(s.auditoria.quien, `service account ${P}%`))
			);
		};

		beforeAll(async () => {
			await limpiar();
			await db.insert(s.usuariosLocales).values({
				id: ADMIN,
				usuario: ADMIN,
				nombre: admin.nombre,
				correo: admin.correo,
				claveHash: 'x',
				roles: ['admin'],
				creadaPor: 'prueba'
			});
			const ahora = new Date();
			await db.insert(s.sensores).values([
				{
					id: EN_LINEA,
					nombre: 'Lab sensor A',
					claveHash: 'i1',
					ultimoLatido: ahora,
					entorno: 'aislada',
					versionAgente: VERSION_MINIMA_AGENTE
				},
				{
					id: DEGRADADO,
					nombre: 'Lab sensor B',
					claveHash: 'i2',
					ultimoLatido: ahora,
					entorno: 'aislada',
					versionAgente: VERSION_MINIMA_AGENTE,
					configuracion: {
						version: '1',
						estado: 'fallida',
						detalle: null,
						cuando: ahora.toISOString()
					}
				},
				{ id: SIN_LATIDO, nombre: 'Lab sensor C', claveHash: 'i3' },
				{
					id: RETIRADO,
					nombre: 'Lab sensor D',
					claveHash: 'i4',
					ultimoLatido: ahora,
					retirado: ahora
				},
				{
					id: SIN_VERSION,
					nombre: 'Lab sensor E',
					claveHash: 'i5',
					ultimoLatido: ahora,
					versionAgente: 'dev'
				}
			]);
		});
		beforeEach(() => {
			frenoToken.olvidar();
			frenoFallos.olvidar();
		});
		afterAll(limpiar);

		const cuenta = async (nombre: string, herramientas: string[] | null) => {
			const r = await crearCuentaServicio(admin, {
				nombre: `${P}-${nombre}`,
				caducaDias: 30,
				herramientas
			});
			if (!r.ok) throw new Error(r.error);
			return r;
		};

		type Ruta = { GET: (e: never) => Response | Promise<Response> };
		const pedir = async (
			ruta: Ruta,
			camino: string,
			token: string,
			params: Record<string, string> = {}
		) => {
			const url = new URL(`https://lab.prueba${camino}`);
			const r = await ruta.GET({
				request: new Request(url, { headers: { authorization: `Bearer ${token}` } }),
				url,
				params,
				getClientAddress: () => '198.51.100.20'
			} as never);
			return { estado: r.status, cuerpo: await r.json(), r };
		};

		const herramientasMcp = async (token: string) => {
			const cliente = new Client({ name: 'purple-team-prueba', version: '1' });
			await cliente.connect(
				new StreamableHTTPClientTransport(new URL('https://lab.prueba/api/mcp'), {
					fetch: async (u: string | URL, init?: RequestInit) => {
						const request = new Request(u, init);
						return rutaMcp.POST({
							request,
							url: new URL(request.url),
							getClientAddress: () => '198.51.100.20'
						} as never);
					},
					requestInit: { headers: { authorization: `Bearer ${token}` } }
				})
			);
			const { tools } = await cliente.listTools();
			await cliente.close();
			return tools.map((t) => t.name);
		};

		it('allowed_tools del índice es lo que enseña tools/list (más las solo de REST)', async () => {
			const sinLista = await cuenta('todas', null);
			const dos = await cuenta('dos', ['list_sensors', 'sensor_health']);
			const lista = await cuenta('lista', ['list_sensors']);
			for (const [c, esperadas] of [
				[sinLista, [...HERRAMIENTAS_LEER]],
				[dos, ['list_sensors', 'sensor_health']],
				[lista, ['list_sensors']]
			] as const) {
				const i = await pedir(rutaIndice, '/api/v1', c.token);
				expect(i.estado).toBe(200);
				expect(i.r.headers.get('sugardaddy-api-version')).toBe('1');
				/* Lo que ya había sigue igual: el campo es aditivo. */
				expect(i.cuerpo.data.token).toMatchObject({ kind: 'service_account', scopes: ['read'] });
				expect(i.cuerpo.data.compatibility.min_agent_version).toBe(VERSION_MINIMA_AGENTE);
				expect(i.cuerpo.data.resources).toContain('/api/v1/sensors');
				expect(i.cuerpo.data.token.allowed_tools).toEqual(esperadas);
				const soloApi = HERRAMIENTAS_SOLO_API as readonly string[];
				expect((await herramientasMcp(c.token)).toSorted()).toEqual(
					i.cuerpo.data.token.allowed_tools.filter((h: string) => !soloApi.includes(h)).toSorted()
				);
			}
			/* El índice y el MCP quedan en la auditoría, como cualquier uso. */
			await volcarUso(Date.now(), true);
			const aud = await db
				.select()
				.from(s.auditoria)
				.where(eq(s.auditoria.quien, `service account ${P}-lista`));
			expect(aud.map((a) => (a.detalle as { via: string }).via)).toEqual(
				expect.arrayContaining(['api', 'mcp'])
			);
			expect(JSON.stringify(aud)).not.toContain(lista.token);
		});

		it('la cuenta de las dos herramientas lee la lista y el detalle; la de solo lista, 403 en el detalle', async () => {
			const dos = await cuenta('dos-b', ['list_sensors', 'sensor_health']);
			const lista = await cuenta('lista-b', ['list_sensors']);
			expect((await pedir(rutaSensores, '/api/v1/sensors', dos.token)).estado).toBe(200);
			const det = await pedir(rutaSensor, `/api/v1/sensors/${EN_LINEA}`, dos.token, {
				id: EN_LINEA
			});
			expect(det.estado).toBe(200);
			expect((await pedir(rutaSensores, '/api/v1/sensors', lista.token)).estado).toBe(200);
			const no = await pedir(rutaSensor, `/api/v1/sensors/${EN_LINEA}`, lista.token, {
				id: EN_LINEA
			});
			expect(no.estado).toBe(403);
			expect(no.cuerpo.error.code).toBe('tool_not_allowed');
			expect(no.r.headers.get('www-authenticate')).toContain('insufficient_scope');
			/* Por el MCP, la herramienta del detalle ni aparece. */
			expect(await herramientasMcp(lista.token)).toEqual(['list_sensors']);
			/* Ninguna escribe: ni la lista ni las dos llegan a otra cosa de sensores. */
			expect(await herramientasMcp(dos.token)).not.toContain('draft_deployment');
		});

		it('revocada: 401 en REST (índice, lista y detalle) y el MCP no habla', async () => {
			const c = await cuenta('revocada', ['list_sensors', 'sensor_health']);
			expect((await pedir(rutaIndice, '/api/v1', c.token)).estado).toBe(200);
			expect(await revocarToken(admin.correo, c.id)).toBe(true);
			for (const [ruta, camino, params] of [
				[rutaIndice, '/api/v1', {}],
				[rutaSensores, '/api/v1/sensors', {}],
				[rutaSensor, `/api/v1/sensors/${EN_LINEA}`, { id: EN_LINEA }]
			] as const) {
				const r = await pedir(ruta, camino, c.token, params);
				expect(r.estado).toBe(401);
				expect(r.cuerpo.error.code).toBe('invalid_token');
			}
			await expect(herramientasMcp(c.token)).rejects.toThrow();
		});

		it('estados online, degraded, offline y retired, y la compatibilidad desconocida', async () => {
			const { token } = await cuenta('estados', ['list_sensors', 'sensor_health']);
			const l = await pedir(rutaSensores, '/api/v1/sensors', token);
			const mios = Object.fromEntries(
				l.cuerpo.data
					.filter((x: { id: string }) => x.id.startsWith(P))
					.map((x: { id: string }) => [x.id, x])
			);
			expect(mios[EN_LINEA]).toMatchObject({
				status: 'online',
				environment: 'isolated',
				agent_version: VERSION_MINIMA_AGENTE,
				meets_minimum: true
			});
			expect(mios[DEGRADADO]).toMatchObject({ status: 'degraded', environment: 'isolated' });
			expect(mios[SIN_LATIDO]).toMatchObject({
				status: 'offline',
				last_heartbeat: null,
				environment: 'unset',
				agent_version: null,
				meets_minimum: null
			});
			expect(mios[RETIRADO]).toMatchObject({ status: 'retired', retired_at: expect.any(String) });
			expect(mios[SIN_VERSION]).toMatchObject({
				status: 'online',
				agent_version: 'dev',
				meets_minimum: null
			});
			const salud = async (id: string) =>
				(await pedir(rutaSensor, `/api/v1/sensors/${id}`, token, { id })).cuerpo.data;
			expect(await salud(EN_LINEA)).toMatchObject({ status: 'online', degraded_reasons: [] });
			expect(await salud(DEGRADADO)).toMatchObject({
				status: 'degraded',
				degraded_reasons: ['configuration_failed']
			});
			expect(await salud(SIN_LATIDO)).toMatchObject({
				status: 'offline',
				degraded_reasons: ['no_recent_heartbeat'],
				version_status: 'unknown'
			});
			expect(await salud(RETIRADO)).toMatchObject({ status: 'retired', degraded_reasons: [] });
			expect(await salud(SIN_VERSION)).toMatchObject({
				meets_minimum: null,
				version_status: 'unknown'
			});
			expect(
				(await pedir(rutaSensor, `/api/v1/sensors/${P}-nada`, token, { id: `${P}-nada` })).estado
			).toBe(404);
		});

		it('un nodo sin sensores: lista vacía, no un error', async () => {
			const { token } = await cuenta('vacio', ['list_sensors']);
			vi.mocked(gestion.sensores).mockResolvedValueOnce([]);
			const r = await pedir(rutaSensores, '/api/v1/sensors', token);
			expect(r.estado).toBe(200);
			expect(r.cuerpo).toEqual({ api_version: '1', data: [] });
		});
	}
);

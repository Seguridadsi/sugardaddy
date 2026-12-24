// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La API v1 y el MCP del nodo en Community, contra la base de .env: un administrador
 * local crea su token y lo usa por REST y por MCP. Sin alertas, informe ni app móvil
 * (son de Cloud), y los eventos salen en el contrato v1 sin técnica de ATT&CK.
 * construir-community.sh copia este fichero en apps/consola/src/lib/server/api.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from '../db/pruebas-auditoria';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

describe.skipIf(!process.env.DATABASE_URL)('API y MCP en Community', async () => {
	process.env.LOGIN_LOCAL = '1';
	const { db, schema: s } = await import('../db');
	const { eq, like, or } = await import('drizzle-orm');
	const { crearToken, hashToken, frenoToken } = await import('./tokens');
	const { TODAS } = await import('./herramientas');
	const { validarV1 } = await import('@sugardaddy/contrato/evento-v1');
	const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
	const { StreamableHTTPClientTransport } =
		await import('@modelcontextprotocol/sdk/client/streamableHttp.js');
	const rutaIndice = await import('../../../routes/api/v1/+server');
	const rutaEventos = await import('../../../routes/api/v1/events/+server');
	const rutaStats = await import('../../../routes/api/v1/stats/+server');
	const rutaIp = await import('../../../routes/api/v1/ips/[ip]/+server');
	const rutaTriaje = await import('../../../routes/api/v1/events/[id]/triage/+server');
	const rutaMcp = await import('../../../routes/api/mcp/+server');

	const P = 'zz-apicom';
	const ADMIN = `${P}-admin`;
	const SENSOR = `${P}-sensor`;
	const TRAMPA = `${P}-ssh`;
	const ORIGEN = '203.0.113.88';
	const EVENTO = crypto.randomUUID();
	const admin = {
		nombre: 'Api Admin',
		correo: `${P}@prueba`,
		oid: `local:${ADMIN}`,
		roles: ['admin']
	};

	const limpiar = async () => {
		await db.delete(s.tokensApi).where(like(s.tokensApi.nombre, `${P}%`));
		await db.delete(s.triaje).where(eq(s.triaje.evento, EVENTO));
		await db.delete(s.eventos).where(like(s.eventos.sensor, `${P}%`));
		await db.delete(s.trampas).where(like(s.trampas.id, `${P}%`));
		await db.delete(s.sensores).where(like(s.sensores.id, `${P}%`));
		await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.id, `${P}%`));
		await borrarAuditoriaDePrueba(
			db,
			or(eq(s.auditoria.quien, admin.correo), like(s.auditoria.quien, `%${P}%`))
		);
	};

	beforeAll(async () => {
		await limpiar();
		await db.insert(s.usuariosLocales).values({
			id: ADMIN,
			usuario: ADMIN,
			nombre: 'Api Admin',
			correo: admin.correo,
			claveHash: 'x',
			roles: ['admin'],
			creadaPor: 'prueba'
		});
		const ahora = new Date();
		await db
			.insert(s.sensores)
			.values({ id: SENSOR, nombre: 'Sensor', claveHash: 'h', ultimoLatido: ahora });
		await db.insert(s.trampas).values({
			id: TRAMPA,
			nombre: 'SSH',
			modulo: 'cowrie',
			tipo: 'contenedor',
			sensor: SENSOR,
			donde: 'contenedor'
		});
		const linea = JSON.stringify({ version: 2, origen: { ip: ORIGEN } });
		await db.insert(s.eventos).values({
			id: EVENTO,
			sensor: SENSOR,
			linea,
			hash: hashToken(linea + P),
			cuando: new Date(ahora.getTime() - 30_000),
			trampa: TRAMPA,
			modulo: 'cowrie',
			tipo: 'contenedor',
			accion: 'autenticacion',
			severidad: 'alta',
			ip: ORIGEN,
			conexionEstablecida: true
		});
	});
	afterAll(limpiar);

	type Ruta = Record<string, (e: never) => Response | Promise<Response>>;
	const pedir = async (
		ruta: Ruta,
		camino: string,
		token: string,
		o: { metodo?: string; params?: Record<string, string>; cuerpo?: unknown } = {}
	) => {
		const url = new URL(`https://nodo.prueba${camino}`);
		const metodo = o.metodo ?? 'GET';
		const request = new Request(url, {
			method: metodo,
			headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
			body: o.cuerpo === undefined ? undefined : JSON.stringify(o.cuerpo)
		});
		const r = await ruta[metodo]({
			request,
			url,
			params: o.params ?? {},
			getClientAddress: () => '198.51.100.9'
		} as never);
		return { estado: r.status, cuerpo: await r.json() };
	};

	it('un administrador local crea un token; REST sin alertas, informe ni móvil', async () => {
		frenoToken.olvidar();
		const r = await crearToken(admin, { nombre: `${P}-rest`, caducaDias: 365, escribir: true });
		if (!r.ok) throw new Error(r.error);
		const i = await pedir(rutaIndice, '/api/v1', r.token);
		expect(i.estado).toBe(200);
		expect(i.cuerpo.data.resources).toContain('/api/v1/events');
		expect(JSON.stringify(i.cuerpo)).not.toMatch(/alerts|reports|mobile/);
		expect(i.cuerpo.data.writes).toEqual([
			'PUT /api/v1/events/{id}/triage',
			'DELETE /api/v1/events/{id}/triage'
		]);

		const ev = await pedir(rutaEventos, `/api/v1/events?decoy=${TRAMPA}`, r.token);
		expect(ev.estado).toBe(200);
		const e = ev.cuerpo.data.events.find((x: { id: string }) => x.id === EVENTO);
		expect(e.attack).toBeNull();
		expect(validarV1('evento', e)).toEqual({ ok: true });

		const st = await pedir(rutaStats, `/api/v1/stats?decoy_id=${TRAMPA}`, r.token);
		expect(st.estado).toBe(200);
		expect(st.cuerpo.data.by_attack_technique).toEqual([]);

		const ip = await pedir(rutaIp, `/api/v1/ips/${ORIGEN}`, r.token, { params: { ip: ORIGEN } });
		expect(ip.estado).toBe(200);
		expect(ip.cuerpo.data.ip.known_source).toBeNull();

		const t = await pedir(rutaTriaje, `/api/v1/events/${EVENTO}/triage`, r.token, {
			metodo: 'PUT',
			params: { id: EVENTO },
			cuerpo: { status: 'reviewed' }
		});
		expect(t.estado).toBe(200);
		expect(t.cuerpo.data.triage.status).toBe('reviewed');
	});

	it('un token de Entra caduca en 90 días como mucho', async () => {
		const entra = { ...admin, oid: `${P}-entra-oid` };
		const r = await crearToken(entra, { nombre: `${P}-entra`, caducaDias: 365 });
		expect(r.ok).toBe(false);
	});

	it('MCP: el cliente del SDK lista solo las herramientas de Community y lee eventos', async () => {
		frenoToken.olvidar();
		const r = await crearToken(admin, {
			nombre: `${P}-mcp`,
			caducaDias: 30,
			proponer: true,
			escribir: true,
			desplegar: true
		});
		if (!r.ok) throw new Error(r.error);
		const alManejador = async (url: string | URL, init?: RequestInit) => {
			const request = new Request(url, init);
			return rutaMcp[request.method as 'POST']({
				request,
				url: new URL(request.url),
				getClientAddress: () => '198.51.100.9'
			} as never);
		};
		const cliente = new Client({ name: 'prueba', version: '1' });
		await cliente.connect(
			new StreamableHTTPClientTransport(new URL('https://nodo.prueba/api/mcp'), {
				fetch: alManejador,
				requestInit: { headers: { authorization: `Bearer ${r.token}` } }
			})
		);
		const { tools } = await cliente.listTools();
		expect(tools.map((x) => x.name).toSorted()).toEqual([...TODAS].toSorted());
		expect(cliente.getInstructions()).not.toMatch(/alerts|monthly/);
		const res = await cliente.callTool({ name: 'list_events', arguments: { decoy_id: TRAMPA } });
		expect(res.isError).toBeFalsy();
		const datos = JSON.parse((res.content as { text: string }[])[0].text);
		expect(datos.events.map((x: { id: string }) => x.id)).toContain(EVENTO);
		await cliente.close();
	});
});

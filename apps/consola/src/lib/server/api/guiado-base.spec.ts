// SPDX-License-Identifier: AGPL-3.0-only
/*
 * MCP guiado (guiado.ts, peticiones.ts), contra la base de .env: alcances
 * (un token de solo lectura no pide aprobaciones), borradores inválidos
 * rechazados, la petición guardada sin desplegar, la aprobación de un
 * administrador que despliega por el alta normal, la revalidación al aprobar,
 * lo que ya no se puede aprobar, el tope de pendientes, la auditoría y el
 * texto del agente limpio. El MCP, con el cliente del SDK contra la ruta real.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));
/* La licencia tiene su banco (plan-licencia-base.spec): aquí el nodo cuenta como licenciado. */
vi.mock('../candado', () => ({
	coberturaLicencia: async () => () => 'cubierta',
	licenciaGuardada: async () => null,
	modulosDeRegistro: async () => []
}));
/* Lo que autoriza el panel: lo cambia cada prueba (así se prueba que aprobar lo vuelve a mirar). */
const autorizadosAhora = vi.hoisted(() => ({ ids: ['cowrie', 'redis'] as string[] }));
vi.mock('../catalogo', async (original) => {
	const catalogo = await original<typeof import('../catalogo')>();
	return {
		...catalogo,
		autorizados: async () => autorizadosAhora.ids,
		trampasAutorizadas: async () =>
			catalogo.honeycosas().filter((h) => autorizadosAhora.ids.includes(h.id)),
		catalogoConSuscripcion: async () =>
			catalogo.honeycosas().map((h) => {
				const incluida = autorizadosAhora.ids.includes(h.id);
				return {
					...h,
					incluida,
					licencia: 'cubierta' as const,
					disponible: incluida,
					dePartner: false,
					conRegistro: false
				};
			})
	};
});

describe.skipIf(!process.env.DATABASE_URL)('MCP guiado', async () => {
	process.env.LOGIN_LOCAL = '1';
	const { db, schema: s } = await import('../db');
	const { and, eq, like, or } = await import('drizzle-orm');
	const { crearToken, revocarToken, frenoToken, frenoFallos, hashToken } = await import('./tokens');
	const { crearSensor } = await import('../gestion');
	const { informarEstado } = await import('../sensor');
	const peticiones = await import('./peticiones');
	const { crearPeticion, aprobarPeticion, rechazarPeticion, textoDeAgente } = peticiones;
	const { textoNoConfiable } = await import('./recursos');
	const { armarBorrador, comprobarPiezas, validarCobertura } = await import('./guiado');
	const { frenoGuiadas, olvidarCacheCobertura, LIMITE_GUIADAS_POR_MINUTO } = await import('./mcp');
	const { desplegarDirecto, olvidarFrenos, LIMITE_POR_MINUTO } = await import('./desplegar');
	const { revocarTokensApiDe } = await import('../auth/local');
	const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
	const { StreamableHTTPClientTransport } =
		await import('@modelcontextprotocol/sdk/client/streamableHttp.js');
	const rutaMcp = await import('../../../routes/api/mcp/+server');
	const rutaAjustes = await import('../../../routes/settings/api/+page.server');
	const rutaDespliegues = await import('../../../routes/api/v1/deployments/+server');
	const rutaValidar = await import('../../../routes/api/v1/deployments/validate/+server');

	const P = 'zz-guiado';
	const ADMIN = `${P}-admin`;
	const SENSOR = `${P}-dentro`;
	const SENSOR_WEB = `${P}-web`;
	const TRAMPA_WEB = `${P}-ssh-web`;
	const admin = {
		nombre: 'Guiado Admin',
		correo: `${P}@prueba`,
		oid: `local:${ADMIN}`,
		roles: ['admin']
	};
	const otroAdmin = { nombre: 'Otro', correo: `${P}-otro@prueba`, roles: ['admin'] };
	let destino = '';

	const limpiar = async () => {
		await db.delete(s.peticionesApi).where(like(s.peticionesApi.tokenNombre, `${P}%`));
		await db.delete(s.tokensApi).where(like(s.tokensApi.nombre, `${P}%`));
		await db.delete(s.eventos).where(like(s.eventos.sensor, `${P}%`));
		await db.delete(s.trampas).where(like(s.trampas.id, `${P}%`));
		await db
			.delete(s.destinos)
			.where(or(like(s.destinos.id, `${P}%`), like(s.destinos.sensor, `${P}%`)));
		await db.delete(s.sensores).where(like(s.sensores.id, `${P}%`));
		await db.delete(s.usuariosLocales).where(like(s.usuariosLocales.id, `${P}%`));
		/* La auditoría no se borra: solo crece (docs/diseno/auditoria-inmutable.md). */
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
		for (const [id, entorno] of [
			[SENSOR, 'dentro'],
			[SENSOR_WEB, 'perimetro-web']
		] as const) {
			await crearSensor('prueba-guiado', { id, nombre: `Sensor ${id}`, red: null, vlan: null });
			await db
				.update(s.sensores)
				.set({ ultimoLatido: new Date(), versionAgente: '0.13.1', registroPrivado: true, entorno })
				.where(eq(s.sensores.id, id));
			await informarEstado(id, [], {
				motor: {
					tipo: 'docker',
					modo: 'rootful',
					version: '27.3.1',
					api: '1.47',
					so: 'linux',
					arquitectura: 'amd64',
					sistema: 'Ubuntu 24.04.1 LTS'
				},
				hechos: { 'red.ipOrigenReal': { valor: true, motivo: 'origen.real' } }
			});
		}
		destino = (await db.select().from(s.destinos).where(eq(s.destinos.sensor, SENSOR)))[0].id;
		/* Un SSH de cara a internet que han atacado: el hueco es que dentro no hay ninguno. */
		await db.insert(s.trampas).values({
			id: TRAMPA_WEB,
			nombre: 'SSH web',
			modulo: 'cowrie',
			tipo: 'contenedor',
			sensor: SENSOR_WEB,
			donde: 'contenedor',
			ejecutor: 'contenedor@1',
			via: 'contenedor',
			parametros: { puertoSsh: 22 },
			colocacion: 'comprobada',
			comprobada: new Date()
		});
		const linea = JSON.stringify({ version: 2, origen: { ip: '203.0.113.5' } });
		await db.insert(s.eventos).values({
			id: crypto.randomUUID(),
			sensor: SENSOR_WEB,
			linea,
			hash: hashToken(linea + P),
			cuando: new Date(Date.now() - 3_600_000),
			trampa: TRAMPA_WEB,
			modulo: 'cowrie',
			tipo: 'contenedor',
			accion: 'autenticacion',
			severidad: 'media',
			ip: '203.0.113.5',
			conexionEstablecida: true
		});
	});
	beforeEach(async () => {
		frenoToken.olvidar();
		frenoFallos.olvidar();
		frenoGuiadas.olvidar();
		olvidarFrenos();
		olvidarCacheCobertura();
		autorizadosAhora.ids = ['cowrie', 'redis'];
		await db.delete(s.peticionesApi).where(like(s.peticionesApi.tokenNombre, `${P}%`));
		await db.delete(s.tokensApi).where(like(s.tokensApi.nombre, `${P}%`));
		await db
			.delete(s.trampas)
			.where(and(like(s.trampas.id, `${P}%`), eq(s.trampas.sensor, SENSOR)));
	});
	afterAll(limpiar);

	const nuevo = async (nombre: string, proponer = false) => {
		const r = await crearToken(admin, { nombre: `${P}-${nombre}`, caducaDias: 30, proponer });
		if (!r.ok) throw new Error(r.error);
		return r;
	};

	/* El cliente del SDK con su fetch apuntado al manejador de la ruta: el protocolo entero, sin red. */
	const conectar = async (token: string) => {
		const cliente = new Client({ name: 'prueba-guiado', version: '1' });
		await cliente.connect(
			new StreamableHTTPClientTransport(new URL('https://nodo.prueba/api/mcp'), {
				fetch: async (url: string | URL, init?: RequestInit) => {
					const request = new Request(url, init);
					return rutaMcp[request.method as 'POST']({
						request,
						url: new URL(request.url),
						getClientAddress: () => '198.51.100.20'
					} as never);
				},
				requestInit: { headers: { authorization: `Bearer ${token}` } }
			})
		);
		const llamar = async (name: string, args: Record<string, unknown> = {}) => {
			const r = await cliente.callTool({ name, arguments: args });
			const texto = (r.content as { text: string }[])[0].text;
			let datos: any;
			try {
				datos = JSON.parse(texto);
			} catch {
				datos = texto;
			}
			return { error: !!r.isError, datos };
		};
		return { cliente, llamar };
	};

	const ctxDe = async (id: string) => {
		const [t] = await db.select().from(s.tokensApi).where(eq(s.tokensApi.id, id));
		return {
			tokenId: t.id,
			nombre: t.nombre,
			alcance: t.alcance,
			tipo: t.tipo,
			creadorOid: t.creadorOid,
			creadorNombre: t.creadorNombre,
			creadorCorreo: t.creadorCorreo,
			quien: `API token ${t.nombre} (${t.creadorCorreo})`,
			autor: `API: ${t.nombre}`
		};
	};
	/* Cada pieza en su puerto, salvo que la prueba diga otro: las aprobadas siguen ocupando el suyo. */
	let puerto = 40000;
	const pieza = (nombre: string, extra: Record<string, unknown> = {}) => ({
		module: 'cowrie',
		sensor_id: SENSOR,
		name: `${P} ${nombre}`,
		parameters: { puertoSsh: puerto++ },
		...extra
	});
	const locals = (u: { nombre: string; correo: string; roles: string[] } = admin) => ({
		usuario: u,
		modoDesarrollo: false
	});
	const accion = async (
		nombre: 'aprobar' | 'rechazar',
		id: string,
		u: { nombre: string; correo: string; roles: string[] } = admin
	) => {
		const cuerpo = new FormData();
		cuerpo.set('id', id);
		return (await rutaAjustes.actions[nombre]({
			request: new Request('http://consola/settings/api', { method: 'POST', body: cuerpo }),
			locals: locals(u)
		} as never)) as any;
	};

	it('alcances: read por defecto, propose solo si se marca, y se ve en la lista', async () => {
		const solo = await nuevo('lectura');
		const prop = await nuevo('propone', true);
		const filas = await db
			.select({ id: s.tokensApi.id, alcance: s.tokensApi.alcance })
			.from(s.tokensApi)
			.where(like(s.tokensApi.nombre, `${P}%`));
		expect(filas.find((f) => f.id === solo.id)!.alcance).toEqual(['read']);
		expect(filas.find((f) => f.id === prop.id)!.alcance).toEqual(['read', 'propose']);
		const datos = (await rutaAjustes.load({
			locals: locals(),
			url: new URL('http://consola/settings/api')
		} as never)) as { tokens: { id: string; alcance: string[] }[] };
		expect(datos.tokens.find((t) => t.id === prop.id)!.alcance).toEqual(['read', 'propose']);
		/* El formulario: la casilla «proponer». */
		const cuerpo = new FormData();
		cuerpo.set('nombre', `${P}-form`);
		cuerpo.set('caduca', '30');
		cuerpo.set('proponer', 'si');
		const r = (await rutaAjustes.actions.crear({
			request: new Request('http://consola/settings/api', { method: 'POST', body: cuerpo }),
			locals: { ...locals(), usuario: admin }
		} as never)) as { creado: { token: string } };
		const [f] = await db
			.select({ alcance: s.tokensApi.alcance })
			.from(s.tokensApi)
			.where(eq(s.tokensApi.hash, hashToken(r.creado.token)));
		expect(f.alcance).toEqual(['read', 'propose']);
	});

	it('MCP: un token de lectura no ve ni puede usar request_approval; uno con propose sí', async () => {
		const solo = await nuevo('mcp-lectura');
		const a = await conectar(solo.token);
		const nombres = (await a.cliente.listTools()).tools.map((t) => t.name);
		expect(nombres).toEqual(
			expect.arrayContaining(['validate_coverage', 'propose_artifact', 'draft_deployment'])
		);
		expect(nombres).not.toContain('request_approval');
		const r = await a.llamar('request_approval', { items: [pieza('x')], reason: 'r' });
		expect(r.error).toBe(true);
		await a.cliente.close();
		/* Y por debajo del MCP, tampoco. */
		const x = await crearPeticion(await ctxDe(solo.id), { piezas: [pieza('x')], motivo: 'r' });
		expect(x).toMatchObject({ ok: false, error: expect.stringContaining('propose') });
		expect(
			await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.tokenId, solo.id))
		).toEqual([]);

		const prop = await nuevo('mcp-propone', true);
		const b = await conectar(prop.token);
		const { tools } = await b.cliente.listTools();
		const ra = tools.find((t) => t.name === 'request_approval')!;
		expect(ra.annotations?.readOnlyHint).toBe(false);
		expect(ra.description).toContain('does NOT deploy');
		for (const t of tools.filter((t) => t.name !== 'request_approval'))
			expect(t.annotations?.readOnlyHint).toBe(true);
		await b.cliente.close();
	});

	it('validate_coverage: lo tocado, sus puertos y los huecos concretos', async () => {
		const { token } = await nuevo('cobertura');
		const { cliente, llamar } = await conectar(token);
		const { datos } = await llamar('validate_coverage', { days: 7 });
		expect(datos.window_days).toBe(7);
		const ssh = datos.services_touched.find(
			(x: { module: string; environment: string }) =>
				x.module === 'cowrie' && x.environment === 'internet_facing'
		);
		expect(ssh).toMatchObject({ events: 1, sources: 1, ports: ['22/tcp'] });
		const codigos = datos.gaps.map((g: { code: string }) => g.code);
		expect(codigos).toContain('attacked_service_not_inside');
		expect(codigos).toContain('sensor_without_decoys');
		const hueco = datos.gaps.find(
			(g: { code: string }) => g.code === 'attacked_service_not_inside'
		);
		expect(hueco.suggestion).toContain(SENSOR);
		/* Ni una IP del atacante. */
		expect(JSON.stringify(datos)).not.toContain('203.0.113.5');
		expect((await llamar('validate_coverage', { days: 1000 })).error).toBe(true);
		await cliente.close();
		/* Directo: la ventana se acota. */
		expect((await validarCobertura(0)).window_days).toBe(30);
	});

	it('propose_artifact: lo que encaja en el sensor, con su porqué, y lo que no', async () => {
		const { token } = await nuevo('propuestas');
		const { cliente, llamar } = await conectar(token);
		const { datos } = await llamar('propose_artifact', { goal: 'SSH server', sensor_id: SENSOR });
		expect(datos.goal_keywords).toEqual(['ssh', 'server']);
		const p = datos.proposals.find((x: { module: string }) => x.module === 'cowrie');
		expect(p).toMatchObject({
			target: { id: destino },
			sensor: { id: SENSOR },
			environment: 'internal',
			method: { executor: 'contenedor@1' }
		});
		expect(p.reasons.join(' ')).toMatch(/Matches the goal/);
		expect(p.reasons.join(' ')).toMatch(/Attackers touched this kind/);
		/* Sin dominio de la empresa ni ajustes al azar en cowrie, no propone nada: valen los de serie. */
		expect(p.suggested_parameters).toEqual({});
		expect(p.ports).toEqual(['2222/tcp']);
		/* Solo lo autorizado: un módulo fuera de la suscripción no sale. */
		const todas = (await llamar('propose_artifact', { sensor_id: SENSOR, limit: 20 })).datos;
		expect(
			todas.proposals.every((x: { module: string }) => ['cowrie', 'redis'].includes(x.module))
		).toBe(true);
		await cliente.close();
	});

	it('draft_deployment: rechaza lo inválido y no escribe nada', async () => {
		const { token } = await nuevo('borrador');
		const { cliente, llamar } = await conectar(token);
		const mal = await llamar('draft_deployment', {
			items: [
				pieza('uno', { module: 'no-existe' }),
				pieza('dos', { parameters: { puertoSsh: 'abc' } }),
				pieza('tres', { parameters: { inventado: 'x' } }),
				pieza('cuatro', { sensor_id: 'no-hay' }),
				pieza('cinco', { name: 'a‮b' })
			]
		});
		expect(mal.error).toBe(true);
		expect(mal.datos.valid).toBe(false);
		/* Un sensor que no existe se dice antes que nada. */
		expect(mal.datos.errors).toEqual([{ item: 3, errors: [expect.stringContaining('sensor_id')] }]);
		const mal2 = await armarBorrador([
			pieza('uno', { module: 'no-existe' }),
			pieza('dos', { parameters: { puertoSsh: 'abc' } }),
			pieza('tres', { parameters: { inventado: 'x' } }),
			pieza('cinco', { name: 'a‮b' }),
			pieza('seis', { parameters: { puertoSsh: 2222 } }),
			pieza('siete', { parameters: { puertoSsh: 2222 } })
		]);
		expect(mal2.ok).toBe(false);
		const por = Object.fromEntries(
			(mal2.ok ? [] : mal2.errores).map((e) => [e.item, e.errors.join(' ')])
		);
		expect(por[0]).toMatch(/not in the catalog|not authorized/);
		expect(por[1]).toMatch(/SSH port/);
		expect(por[2]).toMatch(/does not declare this parameter/);
		expect(por[3]).toMatch(/invisible/);
		/* Dos en el mismo puerto del mismo sensor: la segunda choca con la primera. */
		expect(por[5]).toMatch(/2222\/tcp.*item 4/);
		const bien = await llamar('draft_deployment', {
			items: [pieza('ssh', { parameters: { puertoSsh: 2222 } })]
		});
		expect(bien.error).toBe(false);
		expect(bien.datos.items[0]).toMatchObject({
			module: 'cowrie',
			target: { id: destino },
			id: `${P}-ssh`,
			ports: ['2222/tcp']
		});
		expect(bien.datos.items[0].parameters.nombreEquipo).toBeTruthy();
		await cliente.close();
		expect(await db.select().from(s.trampas).where(eq(s.trampas.sensor, SENSOR))).toEqual([]);
		expect(
			await db
				.select()
				.from(s.peticionesApi)
				.where(like(s.peticionesApi.tokenNombre, `${P}%`))
		).toEqual([]);
	});

	it('request_approval guarda la petición sin desplegar y lo deja en la auditoría', async () => {
		const { token, id } = await nuevo('pide', true);
		const { cliente, llamar } = await conectar(token);
		const motivo = `Attackers <script>alert(1)</script> hit SSH​ outside.‮ ${'x'.repeat(2000)}`;
		const r = await llamar('request_approval', {
			items: [pieza('ssh interno')],
			reason: motivo.slice(0, 1000),
			goal: 'cover\u0007 SSH'
		});
		expect(r.error).toBe(false);
		expect(r.datos).toMatchObject({
			status: 'pending_approval',
			items: [{ id: `${P}-ssh-interno` }]
		});
		/* Un motivo de más de 1000 lo para el esquema del MCP. */
		expect((await llamar('request_approval', { items: [pieza('y')], reason: motivo })).error).toBe(
			true
		);
		await cliente.close();
		const [f] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.tokenId, id));
		expect(f.estado).toBe('pendiente');
		expect(f.creadorCorreo).toBe(admin.correo);
		expect(f.caduca.getTime() - f.creado.getTime()).toBe(7 * 86_400_000);
		expect(f.motivo).not.toMatch(/[​‮]/);
		expect(f.objetivo).toBe('cover SSH');
		expect(f.borrador).toEqual([
			expect.objectContaining({ modulo: 'cowrie', destino, id: `${P}-ssh-interno` })
		]);
		/* Solo lo que entiende el alta. */
		expect(Object.keys(f.borrador[0]).sort()).toEqual(
			['destino', 'escucha', 'id', 'modulo', 'nombre', 'valores', 'via'].sort()
		);
		expect(await db.select().from(s.trampas).where(eq(s.trampas.sensor, SENSOR))).toEqual([]);
		const aud = await db
			.select()
			.from(s.auditoria)
			.where(eq(s.auditoria.accion, 'API deployment requested'));
		expect(aud.some((a) => a.detalle.peticion === f.id && a.quien.includes(`${P}-pide`))).toBe(
			true
		);
		/* Lo ve la consola: el contador y la pestaña. */
		expect(await peticiones.peticionesPendientes()).toBeGreaterThanOrEqual(1);
		const datos = (await rutaAjustes.load({
			locals: locals(),
			url: new URL('http://consola/settings/api?tab=requests')
		} as never)) as {
			peticiones: { id: string; valeAhora: boolean; piezas: { puertos: string[] }[] }[];
		};
		const vista = datos.peticiones.find((x) => x.id === f.id)!;
		expect(vista.valeAhora).toBe(true);
		expect(vista.piezas[0].puertos).toEqual([expect.stringMatching(/^\d+\/tcp$/)]);
	});

	it('deploy: solo con su alcance y caducidad; despliega por el alta normal y avisa alto', async () => {
		/* De más de 90 días no se crea. */
		for (const caducaDias of [365])
			expect(
				await crearToken(admin, { nombre: `${P}-dep-largo`, caducaDias, desplegar: true })
			).toMatchObject({ ok: false, error: expect.stringContaining('90 days') });
		const r = await crearToken(admin, { nombre: `${P}-dep`, caducaDias: 30, desplegar: true });
		if (!r.ok) throw new Error(r.error);
		const [t] = await db.select().from(s.tokensApi).where(eq(s.tokensApi.id, r.id));
		expect(t.alcance).toEqual(['read', 'deploy']);

		/* Uno sin «deploy» no la ve ni la puede llamar. */
		const solo = await nuevo('dep-lectura', true);
		const a = await conectar(solo.token);
		expect((await a.cliente.listTools()).tools.map((x) => x.name)).not.toContain('deploy_decoys');
		expect((await a.llamar('deploy_decoys', { items: [pieza('no')], reason: 'r' })).error).toBe(
			true
		);
		await a.cliente.close();

		const b = await conectar(r.token);
		const dt = (await b.cliente.listTools()).tools.find((x) => x.name === 'deploy_decoys')!;
		expect(dt.annotations?.readOnlyHint).toBe(false);
		expect(dt.description).toContain('without an administrator');
		const x = await b.llamar('deploy_decoys', {
			items: [pieza('directa')],
			reason: 'Cover SSH inside​'
		});
		expect(x.error).toBe(false);
		expect(x.datos).toMatchObject({
			status: 'deployed',
			items: [{ id: `${P}-directa`, result: 'deployed' }]
		});
		const [tr] = await db
			.select()
			.from(s.trampas)
			.where(eq(s.trampas.id, `${P}-directa`));
		expect(tr).toMatchObject({
			modulo: 'cowrie',
			destino,
			sensor: SENSOR,
			ejecutor: 'contenedor@1',
			activo: true
		});
		/* A la auditoría, con el token como quien lo hizo, el motivo limpio y clase alta. */
		const aud = (
			await db.select().from(s.auditoria).where(eq(s.auditoria.accion, 'API decoys deployed'))
		).filter((f) => f.detalle.token === r.id);
		expect(aud).toHaveLength(1);
		expect(aud[0].quien).toContain(`${P}-dep`);
		expect(aud[0].detalle.motivo).toBe('Cover SSH inside');

		/* Lo inválido no despliega nada: un módulo que el panel no autoriza. */
		const mal = await b.llamar('deploy_decoys', {
			items: [pieza('mal', { module: 'mysql' })],
			reason: 'r'
		});
		expect(mal.error).toBe(true);
		expect(
			await db
				.select()
				.from(s.trampas)
				.where(eq(s.trampas.id, `${P}-mal`))
		).toEqual([]);
		/* Su freno: LIMITE_POR_MINUTO llamadas (ya van dos) y la siguiente se para. */
		for (let i = 2; i < LIMITE_POR_MINUTO; i++)
			await b.llamar('deploy_decoys', { items: [pieza(`freno-${i}`)], reason: 'r' });
		const parada = await b.llamar('deploy_decoys', { items: [pieza('de-mas')], reason: 'r' });
		expect(parada).toMatchObject({
			error: true,
			datos: { error: expect.stringContaining('Rate') }
		});
		await b.cliente.close();

		/* Una cuenta de servicio no lo lleva aunque su alcance lo dijera. */
		const ctx = { ...(await ctxDe(r.id)), tipo: 'servicio' as const };
		expect(await desplegarDirecto(ctx, { piezas: [pieza('svc')], motivo: 'r' })).toMatchObject({
			ok: false
		});
	}, 30_000);

	it('REST: /deployments/validate no escribe y /deployments despliega con el mismo control que el MCP', async () => {
		const llamarRest = async (
			ruta: typeof rutaDespliegues | typeof rutaValidar,
			token: string | null,
			cuerpo: unknown,
			path = '/api/v1/deployments'
		) => {
			const request = new Request(`https://nodo.prueba${path}`, {
				method: 'POST',
				headers: {
					'content-type': 'application/json',
					...(token ? { authorization: `Bearer ${token}` } : {})
				},
				body: JSON.stringify(cuerpo)
			});
			const r = await ruta.POST({
				request,
				url: new URL(request.url),
				getClientAddress: () => '198.51.100.21'
			} as never);
			return { estado: r.status, datos: await r.json() };
		};
		olvidarFrenos();
		const dep = await crearToken(admin, {
			nombre: `${P}-rest-dep`,
			caducaDias: 30,
			desplegar: true
		});
		const lee = await nuevo('rest-lee');
		if (!dep.ok) throw new Error(dep.error);

		/* Sin token: 401. Con uno de solo lectura: validar sí, desplegar 403. */
		expect((await llamarRest(rutaDespliegues, null, {})).estado).toBe(401);
		const v = await llamarRest(
			rutaValidar,
			lee.token,
			{ items: [pieza('rest-v')] },
			'/api/v1/deployments/validate'
		);
		expect(v.estado).toBe(200);
		expect(v.datos.data).toMatchObject({ valid: true, items: [{ id: `${P}-rest-v` }] });
		/* Validar no escribe nada. */
		expect(
			await db
				.select()
				.from(s.trampas)
				.where(eq(s.trampas.id, `${P}-rest-v`))
		).toEqual([]);
		const malo = await llamarRest(
			rutaValidar,
			lee.token,
			{ items: [pieza('rest-m', { module: 'mysql' })] },
			'/api/v1/deployments/validate'
		);
		expect(malo.estado).toBe(422);
		expect(malo.datos.data.valid).toBe(false);
		expect(
			(await llamarRest(rutaDespliegues, lee.token, { items: [pieza('x')], reason: 'r' })).estado
		).toBe(403);

		/* Cuerpo mal formado o con campos de más: 400, sin desplegar. */
		expect((await llamarRest(rutaDespliegues, dep.token, { items: [pieza('y')] })).estado).toBe(
			400
		);
		expect(
			(await llamarRest(rutaDespliegues, dep.token, { items: [pieza('y')], reason: 'r', extra: 1 }))
				.estado
		).toBe(400);

		/* Con «deploy»: despliega por el alta normal y lo deja en la auditoría. */
		const ok = await llamarRest(rutaDespliegues, dep.token, {
			items: [pieza('rest-d')],
			reason: 'Cover SSH from a pipeline'
		});
		expect(ok.estado).toBe(200);
		expect(ok.datos.data).toMatchObject({
			status: 'deployed',
			items: [{ id: `${P}-rest-d`, result: 'deployed' }]
		});
		const [tr] = await db
			.select()
			.from(s.trampas)
			.where(eq(s.trampas.id, `${P}-rest-d`));
		expect(tr).toMatchObject({ modulo: 'cowrie', sensor: SENSOR, activo: true });
		const aud = (
			await db.select().from(s.auditoria).where(eq(s.auditoria.accion, 'API decoys deployed'))
		).filter((f) => f.detalle.token === dep.id);
		expect(aud).toHaveLength(1);

		/* Un módulo que el panel no autoriza: 422 y nada desplegado. */
		const no = await llamarRest(rutaDespliegues, dep.token, {
			items: [pieza('rest-n', { module: 'mysql' })],
			reason: 'r'
		});
		expect(no.estado).toBe(422);
		expect(no.datos.error.code).toBe('invalid_draft');
		/* El freno de siempre: pasadas LIMITE_POR_MINUTO llamadas, 429. */
		for (let i = 0; i < LIMITE_POR_MINUTO; i++)
			await llamarRest(rutaDespliegues, dep.token, { items: [pieza(`rest-f${i}`)], reason: 'r' });
		const parada = await llamarRest(rutaDespliegues, dep.token, {
			items: [pieza('rest-de-mas')],
			reason: 'r'
		});
		expect(parada.estado).toBe(429);
	}, 30_000);

	it('el texto del agente se guarda limpio y recortado', () => {
		expect(textoDeAgente('a​b‮c\u{e0041}d\r\ne', 100)).toBe('abcd\ne');
		expect(textoDeAgente('x'.repeat(50), 10)).toBe('x'.repeat(10) + '…');
		expect(textoDeAgente('   ', 10)).toBe('');
		/* Todo \p{Cf} (guion blando, U+2061, U+FFF9…) y los separadores U+2028/2029. */
		expect(textoDeAgente('a\u00adb\u2061c\ufff9d\u2028e\u2029f', 100)).toBe('abcdef');
		expect(textoNoConfiable('x\u2028y\u00adz\u0085w')).toBe('xyzw');
	});

	it('aprobar (un administrador, desde la consola) despliega por el alta normal', async () => {
		const { id } = await nuevo('aprobar', true);
		const r = await crearPeticion(await ctxDe(id), {
			piezas: [pieza('aprobada')],
			motivo: 'Cover SSH inside'
		});
		if (!r.ok) throw new Error(r.error);
		/* Un operador no puede (exigir: ajustes). */
		await expect(
			accion('aprobar', r.id, { nombre: 'Op', correo: `${P}-op@prueba`, roles: ['operador'] })
		).rejects.toMatchObject({ status: 403 });
		const x = await accion('aprobar', r.id);
		expect(x.mensaje).toMatch(/approved/);
		const [t] = await db
			.select()
			.from(s.trampas)
			.where(eq(s.trampas.id, `${P}-aprobada`));
		/* Lo mismo que deja el formulario: su destino, su sensor, la vía que eligió el elector. */
		expect(t).toMatchObject({
			modulo: 'cowrie',
			destino,
			sensor: SENSOR,
			ejecutor: 'contenedor@1',
			activo: true
		});
		expect(t.parametros).toMatchObject({ puertoSsh: expect.any(Number) });
		const [f] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.id, r.id));
		expect(f).toMatchObject({ estado: 'aplicada', decididaPor: admin.correo });
		expect(f.resultado).toEqual([{ id: `${P}-aprobada`, resultado: 'creada' }]);
		const aud = await db.select().from(s.auditoria).where(eq(s.auditoria.quien, admin.correo));
		expect(
			aud.some((a) => a.accion === 'API deployment request approved' && a.detalle.peticion === r.id)
		).toBe(true);
		/* El alta la firma quien aprueba, no el token. */
		expect(
			(await db.select().from(s.auditoria).where(like(s.auditoria.quien, 'API token%'))).some(
				(a) =>
					JSON.stringify(a.detalle).includes(`${P}-aprobada`) &&
					a.accion !== 'API deployment requested'
			)
		).toBe(false);
		/* Ya aplicada: no se aprueba otra vez ni se rechaza. */
		expect((await accion('aprobar', r.id)).data.error).toMatch(/already approved/);
		expect((await accion('rechazar', r.id)).data.error).toMatch(/already approved/);
	});

	it('al aprobar se vuelve a validar: lo que cambió no se aplica', async () => {
		const { id } = await nuevo('revalidar', true);
		const ctx = await ctxDe(id);
		const a = await crearPeticion(ctx, { piezas: [pieza('fuera')], motivo: 'm' });
		const b = await crearPeticion(ctx, { piezas: [pieza('ocupada')], motivo: 'm' });
		if (!a.ok || !b.ok) throw new Error('no se guardó');
		/* El módulo sale de la suscripción después de pedirlo. */
		autorizadosAhora.ids = ['redis'];
		const ra = await aprobarPeticion(admin, a.id);
		expect(ra).toMatchObject({ ok: false, errores: [{ item: 0 }] });
		autorizadosAhora.ids = ['cowrie', 'redis'];
		/* Alguien pone a mano una trampa con el mismo identificador. */
		await db.insert(s.trampas).values({
			id: `${P}-ocupada`,
			nombre: 'Ya está',
			modulo: 'cowrie',
			tipo: 'contenedor',
			sensor: SENSOR,
			donde: 'contenedor'
		});
		const rb = await aprobarPeticion(admin, b.id);
		expect(rb.ok).toBe(false);
		expect(JSON.stringify(rb)).toMatch(/already exists/);
		const filas = await db
			.select({ id: s.peticionesApi.id, estado: s.peticionesApi.estado })
			.from(s.peticionesApi)
			.where(eq(s.peticionesApi.tokenId, id));
		expect(filas.every((f) => f.estado === 'pendiente')).toBe(true);
		expect(
			await db
				.select()
				.from(s.trampas)
				.where(eq(s.trampas.id, `${P}-fuera`))
		).toEqual([]);
	});

	it('caducada, rechazada o de un token revocado no se aprueba; dos a la vez, una sola vez', async () => {
		const { id } = await nuevo('estados', true);
		const ctx = await ctxDe(id);
		const nueva = async (n: string) => {
			const r = await crearPeticion(ctx, { piezas: [pieza(n)], motivo: 'm' });
			if (!r.ok) throw new Error(r.error);
			return r.id;
		};
		const caducada = await nueva('caducada');
		await db
			.update(s.peticionesApi)
			.set({ caduca: new Date(Date.now() - 1000) })
			.where(eq(s.peticionesApi.id, caducada));
		expect(await aprobarPeticion(admin, caducada)).toMatchObject({
			ok: false,
			error: expect.stringMatching(/expired/)
		});
		const rechazada = await nueva('rechazada');
		expect((await accion('rechazar', rechazada)).mensaje).toMatch(/rejected/);
		expect(await aprobarPeticion(admin, rechazada)).toMatchObject({
			ok: false,
			error: expect.stringMatching(/rejected/)
		});
		expect(
			(
				await db
					.select()
					.from(s.auditoria)
					.where(eq(s.auditoria.accion, 'API deployment request rejected'))
			).some((a) => a.detalle.peticion === rechazada)
		).toBe(true);

		/* Dos administradores a la vez: se aplica una vez. */
		const doble = await nueva('doble');
		const [x, y] = await Promise.all([
			aprobarPeticion(admin, doble),
			aprobarPeticion(otroAdmin, doble)
		]);
		expect([x.ok, y.ok].filter(Boolean)).toHaveLength(1);
		expect(
			await db
				.select()
				.from(s.trampas)
				.where(eq(s.trampas.id, `${P}-doble`))
		).toHaveLength(1);

		const huerfana = await nueva('huerfana');
		/* Revocar el token rechaza lo que tenía pendiente: ya no hay nada que aprobar. */
		await revocarToken(admin.correo, id);
		expect(await aprobarPeticion(admin, huerfana)).toMatchObject({
			ok: false,
			error: expect.stringMatching(/rejected/)
		});
		expect((await rechazarPeticion(admin, huerfana)).ok).toBe(false);
		expect(await aprobarPeticion(admin, 'no-es-un-id')).toMatchObject({ ok: false });
	});

	it(`como mucho ${20} pendientes por token`, async () => {
		const { id } = await nuevo('tope', true);
		const ctx = await ctxDe(id);
		await db.insert(s.peticionesApi).values(
			Array.from({ length: peticiones.MAX_PENDIENTES_POR_TOKEN }, () => ({
				tokenId: id,
				tokenNombre: ctx.nombre,
				creadorOid: ctx.creadorOid,
				creadorNombre: ctx.creadorNombre,
				creadorCorreo: ctx.creadorCorreo,
				caduca: new Date(Date.now() + 86_400_000),
				motivo: 'm',
				borrador: []
			}))
		);
		expect(await crearPeticion(ctx, { piezas: [pieza('tope')], motivo: 'm' })).toMatchObject({
			ok: false,
			error: expect.stringContaining('20 pending')
		});
		/* Las caducadas no cuentan. */
		await db
			.update(s.peticionesApi)
			.set({ caduca: new Date(Date.now() - 1000) })
			.where(eq(s.peticionesApi.tokenId, id));
		expect((await crearPeticion(ctx, { piezas: [pieza('tope')], motivo: 'm' })).ok).toBe(true);
	});
	/* ---------- Arreglos de la revisión de seguridad ---------- */

	it('la pantalla enseña cada ajuste entero, sin recortar', async () => {
		const { id } = await nuevo('entero', true);
		const largo = 'srv-' + 'a'.repeat(59);
		const r = await crearPeticion(await ctxDe(id), {
			piezas: [pieza('entero', { parameters: { puertoSsh: 41010, nombreEquipo: largo } })],
			motivo: 'm'
		});
		if (!r.ok) throw new Error(r.error);
		const datos = (await rutaAjustes.load({
			locals: locals(),
			url: new URL('http://consola/settings/api?tab=requests')
		} as never)) as { peticiones: { id: string; piezas: { ajustes: Record<string, string> }[] }[] };
		const p = datos.peticiones.find((x) => x.id === r.id)!.piezas[0];
		expect(p.ajustes.nombreEquipo).toBe(largo);
		/* Con los de serie: lo que de verdad se despliega, multilínea incluida. */
		expect(p.ajustes.accesos).toContain('\n');
	});

	it('revocar un token (o quitar a su creador) rechaza lo que tenía pendiente', async () => {
		const a = await nuevo('revoca-a', true);
		const r1 = await crearPeticion(await ctxDe(a.id), { piezas: [pieza('rev1')], motivo: 'm' });
		if (!r1.ok) throw new Error(r1.error);
		await revocarToken(admin.correo, a.id);
		const [f1] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.id, r1.id));
		expect(f1).toMatchObject({ estado: 'rechazada', decididaPor: admin.correo });
		const aud = await db
			.select()
			.from(s.auditoria)
			.where(eq(s.auditoria.accion, 'API deployment request rejected'));
		expect(
			aud.some((x) => x.detalle.peticion === r1.id && x.detalle.motivo === 'token revoked')
		).toBe(true);
		/* Por auth/local (quitar rol, restablecer, borrar): la misma regla. */
		const b = await nuevo('revoca-b', true);
		const r2 = await crearPeticion(await ctxDe(b.id), { piezas: [pieza('rev2')], motivo: 'm' });
		if (!r2.ok) throw new Error(r2.error);
		expect(await revocarTokensApiDe('prueba-guiado', ADMIN, 'creator removed')).toBe(1);
		const [f2] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.id, r2.id));
		expect(f2.estado).toBe('rechazada');
	});

	it('una revocación entre revalidar y reclamar no se cuela', async () => {
		const { id } = await nuevo('carrera', true);
		const r = await crearPeticion(await ctxDe(id), { piezas: [pieza('carrera')], motivo: 'm' });
		if (!r.ok) throw new Error(r.error);
		/* La revocación «de verdad» la rechazaría: aquí se revoca sin tocar la petición. */
		const x = await aprobarPeticion(admin, r.id, new Date(), async () => {
			await db.update(s.tokensApi).set({ revocado: new Date() }).where(eq(s.tokensApi.id, id));
		});
		expect(x).toMatchObject({ ok: false, error: expect.stringMatching(/revoked/) });
		expect(
			await db
				.select()
				.from(s.trampas)
				.where(eq(s.trampas.id, `${P}-carrera`))
		).toEqual([]);
		const [f] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.id, r.id));
		expect(f.estado).toBe('pendiente');
	});

	it('si una pieza falla al aplicar, la petición queda parcialmente aplicada', async () => {
		const { id } = await nuevo('parcial', true);
		const r = await crearPeticion(await ctxDe(id), {
			piezas: [pieza('parcial-a'), pieza('parcial-b')],
			motivo: 'm'
		});
		if (!r.ok) throw new Error(r.error);
		const x = await aprobarPeticion(admin, r.id, new Date(), async () => {
			/* Otra alta le gana el identificador a la segunda después de revalidar. */
			await db.insert(s.trampas).values({
				id: `${P}-parcial-b`,
				nombre: 'Me adelanto',
				modulo: 'cowrie',
				tipo: 'contenedor',
				sensor: SENSOR,
				donde: 'contenedor'
			});
		});
		expect(x.ok).toBe(true);
		const [f] = await db.select().from(s.peticionesApi).where(eq(s.peticionesApi.id, r.id));
		expect(f.estado).toBe('parcial');
		expect(f.resultado!.map((y) => y.resultado)).toEqual(['creada', 'fallida']);
		expect(peticiones.estadoDe(f)).toBe('partial');
		expect(await aprobarPeticion(admin, r.id)).toMatchObject({ ok: false });
	});

	it('la pestaña no revalida las de un token que ya no vale; tope global de pendientes', async () => {
		const { id } = await nuevo('sin-creador', true);
		const r = await crearPeticion(await ctxDe(id), { piezas: [pieza('sin-creador')], motivo: 'm' });
		if (!r.ok) throw new Error(r.error);
		/* Su creador deja de ser administrador sin pasar por fijarRoles (como en Entra). */
		await db
			.update(s.usuariosLocales)
			.set({ roles: ['lector'] })
			.where(eq(s.usuariosLocales.id, ADMIN));
		try {
			const datos = (await rutaAjustes.load({
				locals: { usuario: { ...admin, oid: undefined }, modoDesarrollo: false },
				url: new URL('http://consola/settings/api?tab=requests')
			} as never)) as {
				peticiones: {
					id: string;
					tokenVale: boolean;
					valeAhora: boolean;
					piezas: { puertos: string[] }[];
				}[];
			};
			const v = datos.peticiones.find((x) => x.id === r.id)!;
			expect(v).toMatchObject({ tokenVale: false, valeAhora: false });
		} finally {
			await db
				.update(s.usuariosLocales)
				.set({ roles: ['admin'] })
				.where(eq(s.usuariosLocales.id, ADMIN));
		}
		const otro = await nuevo('global', true);
		const ctx = await ctxDe(otro.id);
		await db.insert(s.peticionesApi).values(
			Array.from({ length: peticiones.MAX_PENDIENTES_NODO }, () => ({
				tokenId: crypto.randomUUID(),
				tokenNombre: `${P}-relleno`,
				creadorOid: ctx.creadorOid,
				creadorNombre: ctx.creadorNombre,
				creadorCorreo: ctx.creadorCorreo,
				caduca: new Date(Date.now() + 86_400_000),
				motivo: 'm',
				borrador: []
			}))
		);
		expect(await crearPeticion(ctx, { piezas: [pieza('global')], motivo: 'm' })).toMatchObject({
			ok: false,
			error: expect.stringContaining(`${peticiones.MAX_PENDIENTES_NODO} pending`)
		});
	});

	it('el tope por token aguanta peticiones simultáneas', async () => {
		const { id } = await nuevo('simultaneas', true);
		const ctx = await ctxDe(id);
		await db.insert(s.peticionesApi).values(
			Array.from({ length: peticiones.MAX_PENDIENTES_POR_TOKEN - 2 }, () => ({
				tokenId: id,
				tokenNombre: ctx.nombre,
				creadorOid: ctx.creadorOid,
				creadorNombre: ctx.creadorNombre,
				creadorCorreo: ctx.creadorCorreo,
				caduca: new Date(Date.now() + 86_400_000),
				motivo: 'm',
				borrador: []
			}))
		);
		const rs = await Promise.all(
			Array.from({ length: 5 }, (_, i) =>
				crearPeticion(ctx, { piezas: [pieza(`sim-${i}`)], motivo: 'm' })
			)
		);
		expect(rs.filter((x) => x.ok)).toHaveLength(2);
	});

	it('freno propio de las herramientas guiadas y caché corta de validate_coverage', async () => {
		const { token } = await nuevo('freno');
		const { cliente, llamar } = await conectar(token);
		const primera = (await llamar('validate_coverage', { days: 5 })).datos;
		/* Un evento nuevo no se ve hasta que caduca la caché (60 s). */
		const linea = JSON.stringify({ version: 2, extra: 'cache' });
		await db.insert(s.eventos).values({
			id: crypto.randomUUID(),
			sensor: SENSOR_WEB,
			linea,
			hash: hashToken(linea + P + 'cache'),
			cuando: new Date(),
			trampa: TRAMPA_WEB,
			modulo: 'cowrie',
			tipo: 'contenedor',
			accion: 'conexion',
			severidad: 'baja',
			ip: '203.0.113.6',
			conexionEstablecida: true
		});
		expect((await llamar('validate_coverage', { days: 5 })).datos).toEqual(primera);
		olvidarCacheCobertura();
		const ssh = (await llamar('validate_coverage', { days: 5 })).datos.services_touched.find(
			(x: { module: string; environment: string }) =>
				x.module === 'cowrie' && x.environment === 'internet_facing'
		);
		expect(ssh.events).toBe(2);
		for (let i = 3; i < LIMITE_GUIADAS_POR_MINUTO; i++)
			expect((await llamar('propose_artifact', { limit: 1 })).error).toBe(false);
		const frenada = await llamar('draft_deployment', { items: [pieza('freno')] });
		expect(frenada.error).toBe(true);
		expect(String(frenada.datos)).toMatch(/Rate limit/);
		/* Las de lectura siguen con su límite de siempre. */
		expect((await llamar('list_sensors')).error).toBe(false);
		await cliente.close();
	});
	describe('una dirección por trampa y objetivos con sinónimos', () => {
		const VARIAS = `${P}-varias`;
		let destinoVarias = '';
		beforeAll(async () => {
			await crearSensor('prueba-guiado', {
				id: VARIAS,
				nombre: `Sensor ${VARIAS}`,
				red: null,
				vlan: null
			});
			await db
				.update(s.sensores)
				.set({
					ultimoLatido: new Date(),
					versionAgente: '0.26.1',
					registroPrivado: true,
					entorno: 'perimetro-web'
				})
				.where(eq(s.sensores.id, VARIAS));
			await informarEstado(VARIAS, [], {
				motor: {
					tipo: 'docker',
					modo: 'rootful',
					version: '27.3.1',
					api: '1.47',
					so: 'linux',
					arquitectura: 'amd64',
					sistema: 'Ubuntu 24.04.1 LTS'
				},
				hechos: {
					'red.ipOrigenReal': { valor: true, motivo: 'origen.real' },
					'red.direcciones': { valor: ['10.50.0.4', '10.50.0.5', '10.50.0.6'] },
					'sensor.escuchaPorTrampa': { valor: true }
				}
			});
			destinoVarias = (await db.select().from(s.destinos).where(eq(s.destinos.sensor, VARIAS)))[0]
				.id;
		});
		beforeEach(async () => {
			await db.delete(s.trampas).where(eq(s.trampas.sensor, VARIAS));
		});

		it('sin listen_address, cada pieza va a una dirección libre, como una plantilla; sin libre, se avisa', async () => {
			const enVarias = (nombre: string) => pieza(nombre, { sensor_id: VARIAS });
			const b = await armarBorrador([
				enVarias('uno'),
				enVarias('dos'),
				enVarias('tres'),
				enVarias('cuatro')
			]);
			expect(b.ok).toBe(true);
			expect(b.piezas.map((x) => x.escucha)).toEqual(['10.50.0.4', '10.50.0.5', '10.50.0.6', '']);
			expect(b.piezas[0].warnings.join(' ')).toMatch(/chosen by the console: 10\.50\.0\.4/);
			/* La cuarta no tiene dirección libre: se dice, no se publica en todas en silencio. */
			expect(b.piezas[3].warnings.join(' ')).toMatch(/No free address/);
			/* Una dirección que pide el agente se respeta. */
			const pedida = await armarBorrador([{ ...enVarias('pedida'), listen_address: '10.50.0.6' }]);
			expect(pedida.piezas[0].escucha).toBe('10.50.0.6');
		});

		it('la petición guarda la dirección elegida, el aprobador la ve y el alta la usa', async () => {
			const { token } = await nuevo('varias', true);
			const { cliente, llamar } = await conectar(token);
			const enVarias = (nombre: string) => pieza(nombre, { sensor_id: VARIAS });
			const borrador = await llamar('draft_deployment', { items: [enVarias('a'), enVarias('b')] });
			expect(borrador.datos.items.map((x: { listen_address: string }) => x.listen_address)).toEqual(
				['10.50.0.4', '10.50.0.5']
			);
			const r = await llamar('request_approval', {
				items: [enVarias('a2'), enVarias('b2')],
				reason: 'r'
			});
			expect(r.error).toBe(false);
			const [f] = await db
				.select()
				.from(s.peticionesApi)
				.where(eq(s.peticionesApi.id, r.datos.request_id));
			expect(f.borrador.map((x) => x.escucha)).toEqual(['10.50.0.4', '10.50.0.5']);
			/* Si otra trampa coge una de esas direcciones antes de aprobar, el aprobador lo ve. */
			await db.insert(s.trampas).values({
				id: `${P}-ocupa`,
				nombre: 'Ocupa',
				modulo: 'cowrie',
				tipo: 'contenedor',
				sensor: VARIAS,
				destino: destinoVarias,
				donde: 'contenedor',
				ejecutor: 'contenedor@1',
				via: 'contenedor',
				escucha: '10.50.0.4',
				parametros: { puertoSsh: 39999 }
			});
			const c = await comprobarPiezas(f.borrador);
			expect(c.piezas[0].warnings.join(' ')).toMatch(/10\.50\.0\.4 is now also used/);
			await db.delete(s.trampas).where(eq(s.trampas.id, `${P}-ocupa`));
			const a = await accion('aprobar', f.id);
			expect(a.error).toBeUndefined();
			const puestas = await db.select().from(s.trampas).where(eq(s.trampas.sensor, VARIAS));
			expect(puestas.map((x) => x.escucha).toSorted()).toEqual(['10.50.0.4', '10.50.0.5']);
			await cliente.close();
		});
	});
});

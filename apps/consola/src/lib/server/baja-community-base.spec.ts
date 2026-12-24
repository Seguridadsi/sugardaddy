// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La baja en el panel y el paso a Community (D3-A del plan del CRA), con el latido de verdad y un
 * panel de mentira: un 401, un panel caído o un 410 sin aviso firmado no cambian nada; el aviso
 * firmado se guarda y se enseña, pero solo deja pasar a Community con la baja de 30 días (fechas
 * firmadas); un estado normal en medio lo olvida; y el paso deja el canal como histórico y el
 * nodo siguiendo el canal Community con las claves que dejó el actualizador. DATABASE_URL (del
 * entorno o de .env); si no hay, se salta. Prefijo zz-dbaja.
 */
import { readFileSync } from 'node:fs';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	firmarComoPanel,
	firmarEstado,
	firmarRelease,
	firmanteDePrivada,
	generarClaves,
	textoAvisoBaja,
	type AvisoBaja,
	type EstadoDeseado,
	type Release
} from '@sugardaddy/canal';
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

const CLIENTE = 'zz-dbaja-cliente';
const NODO = 'zz-dbaja-nodo';
const SENSOR = 'zz-dbaja-sensor';
const panel = generarClaves();
const otro = generarClaves();
const nodo = generarClaves();
const cloud = generarClaves();
const community = generarClaves();
const DIA = 86_400_000;

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const canalMod = hayBase ? await import('./canal') : ({} as never);
const { and, eq, inArray, or } = await import('drizzle-orm');

const CLAVES = [
	'canal',
	'baja-aviso',
	'antes-cloud',
	'canal-historico',
	'actualizacion',
	'auto-actualizar'
];

describe.skipIf(!hayBase)('la baja en el panel y el paso a Community (D3-A)', () => {
	const { latir, avisoBaja, estadoBaja, bajaParaActualizador, pasadoACommunity } = canalMod;
	const { gestionadoPorPanel, antesCloud, considerarCommunity, actualizacion } = canalMod;
	const { bajaParaSensorRemoto, sensorRemotoPasadoACommunity } = canalMod;
	const ahora = Date.now();
	const aviso = (cambios: Partial<AvisoBaja> = {}): AvisoBaja => ({
		tipo: 'baja',
		version: 1,
		nodo: NODO,
		cliente: CLIENTE,
		baja: new Date(ahora - 40 * DIA).toISOString(),
		emitido: new Date(ahora - 60_000).toISOString(),
		...cambios
	});
	const firmar = async (a: AvisoBaja, con = panel) => {
		const texto = textoAvisoBaja(a);
		return { aviso: texto, ...(await firmarComoPanel(texto, firmanteDePrivada(con.privada))) };
	};
	const estado = (): EstadoDeseado => ({
		version: 1,
		tipo: 'estado',
		cliente: CLIENTE,
		versionObjetivo: '0.0.1',
		release: null,
		anillo: 'general',
		despliegueEnPausa: false,
		soporte: null,
		modulos: [],
		emitido: new Date(ahora).toISOString(),
		caduca: new Date(ahora + 3600_000).toISOString()
	});

	/* Lo que contesta el panel de mentira al próximo latido: estado, cuerpo o «caído». */
	let respuesta: { status: number; cuerpo: unknown } | 'caido' = 'caido';
	const panelDeMentira = async (url: string | URL | Request) => {
		const ruta = new URL(String(url)).pathname;
		if (ruta === '/api/nodo/latido') {
			if (respuesta === 'caido') throw new TypeError('fetch failed');
			return Response.json(respuesta.cuerpo, { status: respuesta.status });
		}
		/* La orden de dirección del repo público (sin panel): no hay. */
		return new Response('{}', { status: 404 });
	};

	const canal = async () => {
		const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'canal'));
		return f?.valor as { error: string | null; clavePrivada?: string } | undefined;
	};
	const limpiar = async () => {
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, CLAVES));
		await borrarAuditoriaDePrueba(
			db,
			or(
				eq(s.auditoria.quien, `node ${NODO}`),
				eq(s.auditoria.quien, `sensor ${SENSOR}`),
				and(
					eq(s.auditoria.quien, 'updater'),
					eq(s.auditoria.accion, 'node moved to the Community channel')
				)
			)
		);
	};
	const atrasarPrimero = async (ms: number) => {
		const a = (await avisoBaja())!;
		await db
			.update(s.ajustes)
			.set({ valor: { ...a, primero: new Date(Date.parse(a.primero) - ms).toISOString() } })
			.where(eq(s.ajustes.clave, 'baja-aviso'));
	};
	const entorno = { EDICION: process.env.EDICION, claves: process.env.PUBLICACION_CLAVES };

	beforeEach(async () => {
		await limpiar();
		await db.insert(s.ajustes).values({
			clave: 'canal',
			valor: {
				panel: 'http://localhost:9',
				nodo: NODO,
				cliente: CLIENTE,
				clavePrivada: nodo.privada,
				clavePublica: nodo.publica,
				clavePublicaPanel: panel.publica,
				cortado: false,
				ultimoContacto: null,
				error: null,
				estado: null
			}
		});
		vi.stubGlobal('fetch', panelDeMentira);
	});
	afterEach(() => vi.unstubAllGlobals());
	afterAll(async () => {
		await limpiar();
		for (const [k, v] of [
			['EDICION', entorno.EDICION],
			['PUBLICACION_CLAVES', entorno.claves]
		] as const)
			if (v === undefined) delete process.env[k];
			else process.env[k] = v;
	});

	it('un 401 o un panel caído no cambian nada', async () => {
		respuesta = { status: 401, cuerpo: { message: 'Revoked node' } };
		await latir();
		expect((await canal())?.error).toMatch(/401/);
		respuesta = 'caido';
		await latir();
		expect(await avisoBaja()).toBeNull();
		expect(await estadoBaja()).toBeNull();
		expect(await gestionadoPorPanel()).toBe(true);
		expect((await bajaParaActualizador()).aviso).toBeNull();
	});

	it('un 410 sin aviso firmado por el panel tampoco', async () => {
		respuesta = { status: 410, cuerpo: await firmar(aviso(), otro) };
		await latir();
		expect(await avisoBaja()).toBeNull();
		expect((await canal())?.error).toMatch(/offboarding notice rejected/);
		respuesta = { status: 410, cuerpo: { message: 'Gone' } };
		await latir();
		expect(await avisoBaja()).toBeNull();
		expect(await gestionadoPorPanel()).toBe(true);
	});

	it('el aviso firmado se guarda y se enseña, pero con menos de 30 días de baja no deja pasar', async () => {
		respuesta = {
			status: 410,
			cuerpo: await firmar(aviso({ baja: new Date(ahora - 5 * DIA).toISOString() }))
		};
		await latir();
		const e = await estadoBaja();
		expect(e).toMatchObject({ vigente: true, lista: false });
		expect(Date.parse(e!.pasa) - Date.parse(e!.baja)).toBe(30 * DIA);
		expect((await canal())?.error).toBeNull();
		await atrasarPrimero(3 * DIA);
		expect((await estadoBaja())?.lista).toBe(false);
		const b = await bajaParaActualizador();
		expect(b).toEqual({
			canal: { nodo: NODO, cliente: CLIENTE, claves: [panel.publica] },
			aviso: null
		});
	});

	it('con 30 días de baja y el aviso visto desde hace un día, el actualizador recibe el aviso', async () => {
		const firmado = await firmar(aviso());
		respuesta = { status: 410, cuerpo: firmado };
		await latir();
		/* Recién visto: la persona aún no ha podido leer el banner. */
		expect((await estadoBaja())?.lista).toBe(false);
		await atrasarPrimero(2 * DIA);
		/* Un 401 o el panel caído en medio no reinician ni adelantan nada. */
		respuesta = { status: 401, cuerpo: {} };
		await latir();
		respuesta = { status: 410, cuerpo: firmado };
		await latir();
		expect((await estadoBaja())?.lista).toBe(true);
		expect((await bajaParaActualizador()).aviso).toEqual(firmado);
	});

	it('un estado normal en medio lo olvida: la cuenta vuelve a empezar', async () => {
		respuesta = { status: 410, cuerpo: await firmar(aviso()) };
		await latir();
		await atrasarPrimero(2 * DIA);
		respuesta = { status: 200, cuerpo: firmarEstado(panel.privada, estado()) };
		await latir();
		expect(await avisoBaja()).toBeNull();
		/* Un aviso firmado antes que ese estado es una repetición: no vale. */
		respuesta = { status: 410, cuerpo: await firmar(aviso()) };
		await latir();
		expect(await avisoBaja()).toBeNull();
		respuesta = {
			status: 410,
			cuerpo: await firmar(aviso({ emitido: new Date(ahora + 1000).toISOString() }))
		};
		await latir();
		expect((await estadoBaja())?.lista).toBe(false);
	});

	it('otra fecha de baja (deshecha y vuelta a dar) empieza de nuevo', async () => {
		respuesta = { status: 410, cuerpo: await firmar(aviso()) };
		await latir();
		await atrasarPrimero(2 * DIA);
		respuesta = {
			status: 410,
			cuerpo: await firmar(aviso({ baja: new Date(ahora - 31 * DIA).toISOString() }))
		};
		await latir();
		expect((await estadoBaja())?.lista).toBe(false);
	});

	it('sin un aviso firmado de 30 días, el actualizador no puede dar el nodo por pasado a Community', async () => {
		expect(await pasadoACommunity({ nodo: NODO, cliente: CLIENTE, clavesCommunity: '' })).toBe(
			false
		);
		for (const f of [
			await firmar(aviso(), otro),
			await firmar(aviso({ baja: new Date(ahora - 5 * DIA).toISOString() }))
		])
			expect(
				await pasadoACommunity({ nodo: NODO, cliente: CLIENTE, clavesCommunity: '', aviso: f })
			).toBe(false);
		expect(await gestionadoPorPanel()).toBe(true);
		expect(await antesCloud()).toBeNull();
	});

	it('el paso deja el canal como histórico y el nodo sigue Community con las claves del actualizador', async () => {
		const firmado = await firmar(aviso());
		respuesta = { status: 410, cuerpo: firmado };
		await latir();
		const clavesCommunity = `community:${community.publica}`;
		/* De otro nodo o cliente, no. */
		expect(
			await pasadoACommunity({ nodo: 'otro', cliente: CLIENTE, clavesCommunity, aviso: firmado })
		).toBe(false);
		/* Aunque la consola ya no tenga el aviso guardado: vale el firmado con el que se hizo. */
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'baja-aviso'));
		expect(
			await pasadoACommunity({ nodo: NODO, cliente: CLIENTE, clavesCommunity, aviso: firmado })
		).toBe(true);
		expect(await gestionadoPorPanel()).toBe(false);
		expect(await avisoBaja()).toBeNull();
		expect(await antesCloud()).toMatchObject({ cliente: CLIENTE, nodo: NODO, clavesCommunity });
		const [h] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, 'canal-historico'));
		expect(h.valor).toMatchObject({ nodo: NODO, cliente: CLIENTE });
		expect((h.valor as Record<string, unknown>).clavePrivada).toBeUndefined();
		/* Repetirlo no hace nada. */
		expect(await pasadoACommunity({ nodo: NODO, cliente: CLIENTE, clavesCommunity })).toBe(true);

		/* Con el entorno de Cloud aún (sin recrear), la versión de Community se comprueba con ellas. */
		process.env.EDICION = 'cloud';
		process.env.PUBLICACION_CLAVES = `cloud:${cloud.publica}`;
		const D = '@sha256:' + 'c'.repeat(64);
		const r: Release = {
			version: '99.0.0',
			publicada: new Date().toISOString(),
			notas: 'x',
			servicios: { consola: `ghcr.io/seguridadsi/sugardaddy-consola${D}` }
		};
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => Response.json(firmarRelease(community.privada, r)))
		);
		expect(await considerarCommunity()).toEqual({ visto: 'pendiente', version: '99.0.0' });
		expect(await actualizacion()).toMatchObject({ estado: 'pendiente', version: '99.0.0' });
		/* Firmada con la de Cloud no vale para Community. */
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'actualizacion'));
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => Response.json(firmarRelease(cloud.privada, r)))
		);
		expect(await considerarCommunity()).toMatchObject({ visto: 'rechazada' });
	});

	it('los sensores remotos: las claves del panel mientras hay canal y el aviso solo cuando el nodo ya pasó', async () => {
		const claves = { nodo: NODO, cliente: CLIENTE, claves: [panel.publica] };
		expect(await bajaParaSensorRemoto()).toEqual({ canal: claves, aviso: null });
		/* Aunque el nodo ya pueda pasar, el sensor remoto no recibe nada hasta que pasa. */
		const firmado = await firmar(aviso());
		respuesta = { status: 410, cuerpo: firmado };
		await latir();
		await atrasarPrimero(2 * DIA);
		expect((await bajaParaActualizador()).aviso).toEqual(firmado);
		expect(await bajaParaSensorRemoto()).toEqual({ canal: claves, aviso: null });
		expect(
			await sensorRemotoPasadoACommunity(SENSOR, { nodo: NODO, cliente: CLIENTE, aviso: firmado })
		).toBe(false);

		expect(
			await pasadoACommunity({
				nodo: NODO,
				cliente: CLIENTE,
				clavesCommunity: `community:${community.publica}`,
				aviso: firmado
			})
		).toBe(true);
		/* Ya pasó: el canal histórico (sin la clave privada) y el aviso con el que lo hizo. */
		expect(await bajaParaSensorRemoto()).toEqual({ canal: claves, aviso: firmado });

		/* Lo que dice el sensor solo se apunta con ese aviso, firmado por el panel. */
		for (const b of [
			{ nodo: NODO, cliente: CLIENTE, aviso: await firmar(aviso(), otro) },
			{ nodo: 'otro', cliente: CLIENTE, aviso: firmado },
			{ nodo: NODO, cliente: CLIENTE }
		])
			expect(await sensorRemotoPasadoACommunity(SENSOR, b)).toBe(false);
		expect(
			await sensorRemotoPasadoACommunity(SENSOR, { nodo: NODO, cliente: CLIENTE, aviso: firmado })
		).toBe(true);
		const filas = await db
			.select()
			.from(s.auditoria)
			.where(
				and(
					eq(s.auditoria.quien, `sensor ${SENSOR}`),
					eq(s.auditoria.accion, 'remote sensor moved to the Community channel')
				)
			);
		expect(filas).toHaveLength(1);
	});

	it('un nodo sin panel y que no viene de Cloud no da nada a sus sensores remotos', async () => {
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'canal'));
		expect(await bajaParaSensorRemoto()).toEqual({ canal: null, aviso: null });
	});
});

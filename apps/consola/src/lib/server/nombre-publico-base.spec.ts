// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El nombre público por la ruta del actualizador (GET y POST /api/actualizador/nombre-publico)
 * y la IP que se propone, contra una base de datos de verdad (DATABASE_URL de .env, como
 * capacidades.spec.ts); si no hay, se salta. El panel no se llama: el canal y el registro
 * se sustituyen y cada prueba dice qué contestan.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from './db/pruebas-auditoria';

let hayBase = false;
try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
} catch {
	/* Sin .env: vale DATABASE_URL del entorno. */
}
hayBase = !!process.env.DATABASE_URL;

const TOKEN = 'a'.repeat(40);
process.env.ACTUALIZADOR_TOKEN = TOKEN;
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

/* Lo que contesta el panel en cada prueba, y lo que se le mandó. */
const panel = vi.hoisted(() => ({
	gestionado: true,
	registrado: false,
	respuesta: null as Response | null,
	/* Si hay, se gastan antes que `respuesta`, una por llamada. */
	cola: [] as Response[],
	llamadas: [] as { ruta: string; cuerpo: unknown }[]
}));
vi.mock('./canal', () => ({
	gestionadoPorPanel: async () => panel.gestionado,
	llamarAlPanel: async (ruta: string, cuerpo: string) => {
		panel.llamadas.push({ ruta, cuerpo: JSON.parse(cuerpo) });
		return panel.cola.shift() ?? panel.respuesta;
	}
}));
vi.mock('./registro', () => ({
	puedeRegistrarse: async () => !panel.gestionado,
	tieneRegistro: async () => panel.registrado,
	llamarPorRegistro: async (ruta: string, cuerpo: unknown) => {
		panel.llamadas.push({ ruta, cuerpo });
		return panel.cola.shift() ?? panel.respuesta;
	}
}));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const np = hayBase ? await import('./nombre-publico') : ({} as never);
const ruta = hayBase ? await import('../../routes/api/actualizador/nombre-publico/+server') : null;
const { eq, like } = await import('drizzle-orm');

const QUIEN = 'zz-np-prueba';
const SENSOR = 'zz-np-sensor';
const NOMBRE = 'abcdefgh2345.nodos.seguridadsi.com';
const CSR =
	'-----BEGIN CERTIFICATE REQUEST-----\nMIIBAzCBqgIBADAAMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END CERTIFICATE REQUEST-----\n';

async function limpiar() {
	await db.delete(s.ajustes).where(eq(s.ajustes.clave, 'nombrePublico'));
	await db.delete(s.sensores).where(like(s.sensores.id, `${SENSOR}%`));
	await borrarAuditoriaDePrueba(db, eq(s.auditoria.quien, QUIEN));
}

const pedir = (metodo: 'GET' | 'POST', cuerpo?: string, token = TOKEN) => {
	const request = new Request('http://consola:3000/api/actualizador/nombre-publico', {
		method: metodo,
		headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
		body: cuerpo
	});
	return (metodo === 'GET' ? ruta!.GET : ruta!.POST)({ request } as never);
};
const estado = async (p: Promise<Response>) => {
	try {
		return (await p).status;
	} catch (e) {
		return (e as { status: number }).status;
	}
};
const responder = (status: number, cuerpo: unknown) => {
	panel.respuesta = Response.json(cuerpo, { status });
};

describe.skipIf(!hayBase)('nombre público del nodo', () => {
	beforeAll(limpiar);
	afterAll(limpiar);
	beforeEach(() => {
		panel.gestionado = true;
		panel.registrado = false;
		panel.respuesta = null;
		panel.cola = [];
		panel.llamadas = [];
	});

	it('sin el token del actualizador, 401', async () => {
		expect(await estado(pedir('GET', undefined, 'b'.repeat(40)))).toBe(401);
		expect(await estado(pedir('POST', JSON.stringify({ csr: CSR }), 'x'))).toBe(401);
	});

	it('apagado: GET dice que no y POST no llama al panel', async () => {
		expect(await (await pedir('GET')).json()).toEqual({ activo: false });
		const r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(409);
		expect(panel.llamadas).toEqual([]);
	});

	it('encenderlo pide el nombre por el canal y lo guarda, con su zona', async () => {
		responder(200, { nombre: NOMBRE, zona: 'nodos.seguridadsi.com' });
		expect(await np.activar('10.0.0.5', QUIEN)).toEqual({ ok: true, nombre: NOMBRE });
		expect(panel.llamadas).toEqual([
			{ ruta: '/api/nodo/nombre-publico', cuerpo: { ip: '10.0.0.5' } }
		]);
		expect(await (await pedir('GET')).json()).toEqual({ activo: true, nombre: NOMBRE });
		expect(await np.nombrePublicoActivo()).toBe(NOMBRE);
		expect((await np.leerNombrePublico())?.zona).toBe('nodos.seguridadsi.com');
	});

	it('una IP que no vale no llega al panel; un nombre raro del panel no se guarda', async () => {
		expect((await np.activar('127.0.0.1', QUIEN)).ok).toBe(false);
		expect(panel.llamadas).toEqual([]);
		responder(200, { nombre: 'evil.com/x' });
		expect((await np.activar('10.0.0.6', QUIEN)).ok).toBe(false);
		expect((await np.leerNombrePublico())?.ip).toBe('10.0.0.5');
	});

	it('POST pasa tal cual el 202 y luego el 200, y lo apunta', async () => {
		responder(202, { estado: 'emitiendo', reintentar: 20 });
		let r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(202);
		expect(await r.json()).toEqual({ estado: 'emitiendo', reintentar: 20 });
		expect(panel.llamadas.at(-1)).toEqual({
			ruta: '/api/nodo/certificado-publico',
			cuerpo: { csr: CSR }
		});
		expect((await np.leerNombrePublico())?.estado).toBe('emitiendo');

		const caduca = '2027-03-04T00:00:00.000Z';
		const cuerpo = { nombre: NOMBRE, certificado: '-----BEGIN CERTIFICATE-----', caduca };
		responder(200, cuerpo);
		r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(200);
		expect(await r.json()).toEqual(cuerpo);
		const g = await np.leerNombrePublico();
		expect(g).toMatchObject({ activo: true, nombre: NOMBRE, estado: 'listo', caduca });
		expect(g?.detalle).toBeUndefined();
	});

	it('POST pasa los fallos (429, 502) con su cuerpo y apunta el detalle', async () => {
		responder(429, { resultado: 'cupo', reintentar: 3600 });
		let r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(429);
		expect(await r.json()).toEqual({ resultado: 'cupo', reintentar: 3600 });
		responder(502, { resultado: 'fallo', detalle: 'DNS-01 timed out' });
		r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(502);
		expect(await np.leerNombrePublico()).toMatchObject({
			estado: 'fallo',
			detalle: 'DNS-01 timed out'
		});
	});

	it('el error del nodo se apunta y no va al panel; un CSR sin error lo borra', async () => {
		responder(202, { estado: 'emitiendo', reintentar: 20 });
		const r = await pedir('POST', JSON.stringify({ csr: CSR, error: 'caddy did not reload' }));
		expect(r.status).toBe(202);
		expect(panel.llamadas.at(-1)).toEqual({
			ruta: '/api/nodo/certificado-publico',
			cuerpo: { csr: CSR }
		});
		expect((await np.leerNombrePublico())?.falloNodo?.detalle).toBe('caddy did not reload');
		expect((await pedir('POST', JSON.stringify({ csr: CSR, error: 42 }))).status).toBe(400);
		responder(202, { estado: 'emitiendo', reintentar: 20 });
		await pedir('POST', JSON.stringify({ csr: CSR }));
		expect((await np.leerNombrePublico())?.falloNodo).toBeUndefined();
	});

	it('409 sin-nombre o 400 csr-invalido: pide el nombre otra vez, una, y pasa la respuesta', async () => {
		const OTRO = 'zyxwvuts7654.nodos.seguridadsi.com';
		panel.cola = [
			Response.json({ resultado: 'sin-nombre' }, { status: 409 }),
			Response.json({ nombre: OTRO, zona: 'nodos.seguridadsi.com' })
		];
		let r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(409);
		expect(await r.json()).toEqual({ resultado: 'sin-nombre' });
		expect(panel.llamadas.map((l) => l.ruta)).toEqual([
			'/api/nodo/certificado-publico',
			'/api/nodo/nombre-publico'
		]);
		expect(panel.llamadas[1].cuerpo).toEqual({ ip: '10.0.0.5' });
		let g = await np.leerNombrePublico();
		expect(g).toMatchObject({ activo: true, nombre: OTRO, ip: '10.0.0.5', estado: 'pendiente' });
		expect(g?.caduca).toBeUndefined();
		expect(await (await pedir('GET')).json()).toEqual({ activo: true, nombre: OTRO });

		/* El panel vuelve a dar el de antes (400 por un CSR con el nombre viejo). */
		panel.llamadas = [];
		panel.cola = [
			Response.json({ resultado: 'csr-invalido' }, { status: 400 }),
			Response.json({ nombre: NOMBRE })
		];
		r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(400);
		expect(panel.llamadas).toHaveLength(2);
		g = await np.leerNombrePublico();
		expect(g).toMatchObject({ nombre: NOMBRE, estado: 'pendiente' });

		/* Si el nombre tampoco sale, se queda en sin-nombre y no se insiste. */
		panel.llamadas = [];
		panel.cola = [
			Response.json({ resultado: 'sin-nombre' }, { status: 409 }),
			Response.json({ resultado: 'fallo' }, { status: 500 })
		];
		r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(409);
		expect(panel.llamadas).toHaveLength(2);
		expect((await np.leerNombrePublico())?.estado).toBe('sin-nombre');
		expect((await np.leerNombrePublico())?.nombre).toBe(NOMBRE);
	});

	it('un registro que el panel no reconoce: 409 registro-desconocido, no 404', async () => {
		panel.gestionado = false;
		panel.registrado = true;
		const desconocido = () => Response.json({ resultado: 'desconocido' }, { status: 404 });
		panel.cola = [desconocido(), desconocido()];
		const r = await pedir('POST', JSON.stringify({ csr: CSR }));
		expect(r.status).toBe(409);
		expect(await r.json()).toEqual({ resultado: 'registro-desconocido' });
		expect((await np.leerNombrePublico())?.estado).toBe('registro-desconocido');
		const a = await np.activar('10.0.0.5', QUIEN);
		expect(a.ok).toBe(false);
		expect(!a.ok && a.error).toMatch(/registration/);
		/* Registrado de nuevo, encenderlo lo deja como nuevo. */
		responder(200, { nombre: NOMBRE });
		expect((await np.activar('10.0.0.5', QUIEN)).ok).toBe(true);
		expect((await np.leerNombrePublico())?.estado).toBe('pendiente');
	});

	it('POST con un cuerpo de más de 8 KB o sin CSR no llega al panel', async () => {
		const grande = JSON.stringify({ csr: CSR + 'A'.repeat(9000) });
		expect((await pedir('POST', grande)).status).toBe(413);
		expect((await pedir('POST', JSON.stringify({ csr: 'hola' }))).status).toBe(400);
		expect((await pedir('POST', 'no es json')).status).toBe(400);
		expect(panel.llamadas).toEqual([]);
	});

	it('un Community registrado va por el registro', async () => {
		panel.gestionado = false;
		panel.registrado = true;
		responder(202, { estado: 'emitiendo', reintentar: 15 });
		expect((await pedir('POST', JSON.stringify({ csr: CSR }))).status).toBe(202);
		expect(panel.llamadas).toEqual([
			{ ruta: '/api/registro/certificado-publico', cuerpo: { csr: CSR } }
		]);
	});

	it('sin canal ni registro no está disponible', async () => {
		panel.gestionado = false;
		expect(await np.viaDelNodo()).toBeNull();
		expect((await np.activar('10.0.0.5', QUIEN)).ok).toBe(false);
		expect((await pedir('POST', JSON.stringify({ csr: CSR }))).status).toBe(503);
		expect(panel.llamadas).toEqual([]);
	});

	it('apagarlo: GET dice que no y el formulario por el nombre deja de valer', async () => {
		await np.desactivar(QUIEN);
		expect(await (await pedir('GET')).json()).toEqual({ activo: false });
		expect(await np.nombrePublicoActivo()).toBeNull();
		expect((await np.leerNombrePublico())?.nombre).toBe(NOMBRE);
	});

	it('la IP propuesta: la de ORIGIN si es IP; si no, la del sensor local', async () => {
		const antes = { ORIGIN: process.env.ORIGIN, CONSOLA_URL: process.env.CONSOLA_URL };
		try {
			process.env.ORIGIN = 'https://192.168.7.7';
			expect(await np.ipSugerida()).toBe('192.168.7.7');
			process.env.ORIGIN = 'https://consola.empresa.es';
			await db.insert(s.sensores).values({
				id: SENSOR,
				nombre: SENSOR,
				claveHash: 'x',
				creado: new Date('2000-01-01T00:00:00Z'),
				capacidades: {
					hechos: { 'red.direcciones': { valor: ['127.0.0.1', '10.20.30.40'] } }
				} as never
			});
			expect(await np.ipSugerida()).toBe('10.20.30.40');
		} finally {
			for (const [k, v] of Object.entries(antes))
				if (v === undefined) delete process.env[k];
				else process.env[k] = v;
		}
	});
});

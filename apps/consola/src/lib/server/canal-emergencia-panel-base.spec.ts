// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La rotación de emergencia de las claves del panel (docs/administrador/claves/compromiso.md):
 * un nodo con raíz acepta la orden firmada por una llave raíz y rechaza la firmada con la clave
 * vieja del panel o con una de publicación; la busca en el repo público aunque el panel le
 * conteste. DATABASE_URL (del entorno o de .env); si no hay, se salta.
 */
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	firmanteDePrivada,
	firmarCon,
	firmarEmergenciaPanel,
	generarClaves,
	huella,
	type OrdenEmergenciaPanel
} from '@sugardaddy/canal';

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

const llaveCasa = generarClaves();
const llaveFuera = generarClaves();
const publicacion = generarClaves();
const panelViejo = generarClaves();
const nodo = generarClaves();
const hsmNuevo = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
	.publicKey.export({ format: 'der', type: 'spki' })
	.toString('base64');
const PANEL = 'https://sugardaddy-central.azurewebsites.net';
const AHORA = Date.parse('2026-12-20T00:00:00.000Z');
const orden = (o: Partial<OrdenEmergenciaPanel> = {}): OrdenEmergenciaPanel => ({
	tipo: 'emergencia-panel',
	version: 1,
	antes: ['sugardaddy-central.azurewebsites.net'],
	clavesPanel: { claves: [hsmNuevo], reemplaza: [huella(panelViejo.publica)] },
	emitida: '2026-12-19T00:00:00.000Z',
	caduca: '2027-01-19T00:00:00.000Z',
	...o
});
const con = (k: { privada: string; publica: string }) => firmanteDePrivada(k.privada, k.publica);
/* Firmada como la raíz, pero con cualquier clave. */
const firmar = (o: OrdenEmergenciaPanel, k = llaveCasa) => firmarEmergenciaPanel(o, [con(k)]);
const CLAVES = [
	'canal',
	'panel-emergencia',
	'panel-emergencia-mala',
	'panel-orden',
	'panel-orden-mala'
];

describe.skipIf(!hayBase)('rotación de emergencia de las claves del panel', async () => {
	const { db, schema: s } = await import('./db');
	const { inArray } = await import('drizzle-orm');
	const {
		aplicarEmergenciaPanel,
		aplicarOrdenPanel,
		buscarEmergenciaPanel,
		estadoCanal,
		_olvidarBusquedaEmergenciaPanel
	} = await import('./canal');

	const fijar = (extra: Record<string, unknown> = {}) =>
		db.insert(s.ajustes).values({
			clave: 'canal',
			valor: {
				panel: PANEL,
				nodo: 'zz-em-nodo',
				cliente: 'zz-em',
				clavePrivada: nodo.privada,
				clavePublica: nodo.publica,
				clavePublicaPanel: panelViejo.publica,
				cortado: false,
				ultimoContacto: new Date().toISOString(),
				error: null,
				estado: null,
				...extra
			}
		});
	const huellas = async () => (await estadoCanal())!.huellasPanel;
	const limpiar = () => db.delete(s.ajustes).where(inArray(s.ajustes.clave, CLAVES));

	beforeEach(async () => {
		process.env.PUBLICACION_CLAVES = `delegaciones:${publicacion.publica}`;
		process.env.PUBLICACION_CLAVE_PUBLICA = '';
		process.env.PUBLICACION_RAIZ = `1:${llaveCasa.publica},${llaveFuera.publica}`;
		await limpiar();
	});
	afterEach(() => vi.unstubAllGlobals());
	afterAll(async () => {
		await limpiar();
		delete process.env.PUBLICACION_CLAVES;
		delete process.env.PUBLICACION_CLAVE_PUBLICA;
		delete process.env.PUBLICACION_RAIZ;
	});

	it('firmada por una llave raíz: confía solo en la clave nueva del panel', async () => {
		await fijar();
		expect(await aplicarEmergenciaPanel(firmar(orden(), llaveFuera), AHORA)).toBe('aplicada');
		expect(await huellas()).toEqual([huella(hsmNuevo)]);
		expect((await estadoCanal())!.panel).toBe(PANEL);
	});

	it('firmada con la clave vieja del panel o con una de publicación: no cambia nada', async () => {
		await fijar();
		expect(await aplicarEmergenciaPanel(firmar(orden(), panelViejo), AHORA)).toBe('rechazada');
		expect(await aplicarEmergenciaPanel(firmar(orden(), publicacion), AHORA)).toBe('rechazada');
		/* La rotación de vuelta a la clave vieja, firmada con ella, por la orden del panel: tampoco. */
		const vuelta = JSON.stringify({
			tipo: 'panel',
			version: 1,
			direccion: 'https://panel.atacante.example',
			antes: ['sugardaddy-central.azurewebsites.net'],
			desde: '2026-12-19T00:00:00.000Z',
			caduca: '2027-01-19T00:00:00.000Z',
			clavesPanel: { claves: [panelViejo.publica] },
			emitida: '2026-12-19T00:00:00.000Z'
		});
		expect(
			await aplicarOrdenPanel(
				{ orden: vuelta, ...firmarCon(vuelta, con(panelViejo)) },
				'estatica',
				AHORA
			)
		).toBe('rechazada');
		/* Texto tocado tras firmar. */
		const f = firmar(orden());
		expect(
			await aplicarEmergenciaPanel(
				{ ...f, orden: f.orden.replace(hsmNuevo, panelViejo.publica) },
				AHORA
			)
		).toBe('rechazada');
		expect(await huellas()).toEqual([huella(panelViejo.publica)]);
	});

	it('tras rotar, la clave vieja no vuelve: ni con una orden más vieja ni repitiendo', async () => {
		await fijar();
		expect(await aplicarEmergenciaPanel(firmar(orden()), AHORA)).toBe('aplicada');
		expect(await aplicarEmergenciaPanel(firmar(orden()), AHORA)).toBe('no-aplica');
		const atras = orden({
			clavesPanel: { claves: [panelViejo.publica], reemplaza: [huella(hsmNuevo)] },
			emitida: '2026-12-18T00:00:00.000Z'
		});
		expect(await aplicarEmergenciaPanel(firmar(atras), AHORA)).toBe('no-aplica');
		expect(await huellas()).toEqual([huella(hsmNuevo)]);
	});

	it('de otro panel, caducada, sin raíz en el nodo o con el canal cortado: no aplica', async () => {
		await fijar();
		expect(
			await aplicarEmergenciaPanel(firmar(orden({ antes: ['central.msp.example'] })), AHORA)
		).toBe('no-aplica');
		expect(
			await aplicarEmergenciaPanel(firmar(orden()), Date.parse('2027-01-20T00:00:00.000Z'))
		).toBe('no-aplica');
		/* Una lista que no toca ninguna de sus claves (otro panel con el mismo nombre). */
		expect(
			await aplicarEmergenciaPanel(firmar(orden({ clavesPanel: { claves: [hsmNuevo] } })), AHORA)
		).toBe('no-aplica');
		delete process.env.PUBLICACION_RAIZ;
		expect(await aplicarEmergenciaPanel(firmar(orden()), AHORA)).toBe('rechazada');
		process.env.PUBLICACION_RAIZ = `1:${llaveCasa.publica},${llaveFuera.publica}`;
		await limpiar();
		await fijar({ cortado: true });
		expect(await aplicarEmergenciaPanel(firmar(orden()), AHORA)).toBe('no-aplica');
		expect(await huellas()).toEqual([huella(panelViejo.publica)]);
	});

	it('puede llevar a otra dirección (tenant perdido)', async () => {
		await fijar();
		const nueva = 'https://panel-dr.neutro.example';
		expect(await aplicarEmergenciaPanel(firmar(orden({ direccion: nueva })), AHORA)).toBe(
			'aplicada'
		);
		expect((await estadoCanal())!.panel).toBe(nueva);
	});

	it('la busca en el repo público aunque el panel le conteste', async () => {
		await fijar();
		const vigente = firmar(
			orden({
				emitida: new Date(Date.now() - 86_400_000).toISOString(),
				caduca: new Date(Date.now() + 10 * 86_400_000).toISOString()
			})
		);
		const pedidas: string[] = [];
		vi.stubGlobal('fetch', async (url: string) => {
			pedidas.push(url);
			return new Response(JSON.stringify(vigente));
		});
		_olvidarBusquedaEmergenciaPanel();
		await buscarEmergenciaPanel();
		expect(pedidas).toEqual([
			'https://raw.githubusercontent.com/Seguridadsi/sugardaddy/main/transparencia/emergencia-panel.json'
		]);
		expect(await huellas()).toEqual([huella(hsmNuevo)]);
		/* Y no más de una vez cada media hora. */
		await buscarEmergenciaPanel();
		expect(pedidas.length).toBe(1);
	});
});

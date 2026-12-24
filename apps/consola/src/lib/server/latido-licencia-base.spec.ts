// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La licencia en el latido (aud. 14-nov R9, docs/administrador/clientes/licencias.md): el nodo
 * dice con qué licencia corre (su huella, sha256 del texto firmado) y qué módulos de pago tiene
 * en marcha; nada del cliente. Va también en el latido mínimo. DATABASE_URL (del entorno o de
 * .env); si no hay, se salta. Prefijo zz-llic.
 */
import { readFileSync } from 'node:fs';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { firmarEstado, generarClaves, huellaTexto, type EstadoDeseado } from '@sugardaddy/canal';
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

const P = 'zz-llic';
const CLIENTE = `${P}-cliente`;
const SENSOR = `${P}-sensor`;
const QUIEN = `${P}@prueba`;
const panel = generarClaves();
const nodo = generarClaves();
const TEXTO = JSON.stringify({ cliente: CLIENTE, nodo: `${P}-nodo`, modulos: ['mysql', 'rdp'] });

describe.skipIf(!hayBase)('la licencia en el latido', async () => {
	const { db, schema: s } = await import('./db');
	const { eq, inArray, like } = await import('drizzle-orm');
	const { latir } = await import('./canal');
	const { guardarLatidoMinimo } = await import('./consultas');

	let cuerpos: Record<string, unknown>[] = [];
	const estado = (): EstadoDeseado => ({
		version: 1,
		cliente: CLIENTE,
		versionObjetivo: '0.0.1',
		release: null,
		anillo: 'general',
		despliegueEnPausa: false,
		soporte: null,
		modulos: [],
		emitido: new Date().toISOString(),
		caduca: new Date(Date.now() + 600_000).toISOString()
	});
	const panelDeMentira = async (url: string | URL | Request, init?: RequestInit) => {
		if (new URL(String(url)).pathname === '/api/nodo/latido') {
			cuerpos.push(JSON.parse(String(init?.body ?? '{}')));
			return new Response(JSON.stringify(firmarEstado(panel.privada, estado())), { status: 200 });
		}
		return new Response('{}', { status: 202 });
	};

	const limpiar = async () => {
		await db.delete(s.trampas).where(like(s.trampas.id, `${P}-%`));
		await db.delete(s.sensores).where(eq(s.sensores.id, SENSOR));
		await db
			.delete(s.ajustes)
			.where(inArray(s.ajustes.clave, ['canal', 'latido-minimo', 'licencia']));
		await borrarAuditoriaDePrueba(db, eq(s.auditoria.quien, QUIEN));
	};
	const trampa = (id: string, modulo: string, colocacion: 'comprobada' | 'por-colocar') =>
		db.insert(s.trampas).values({
			id: `${P}-${id}`,
			nombre: id,
			modulo,
			tipo: 'contenedor',
			sensor: SENSOR,
			parametros: {},
			donde: '0.0.0.0:1',
			colocacion,
			comprobada: colocacion === 'comprobada' ? new Date() : null
		});

	beforeEach(async () => {
		await limpiar();
		await db.insert(s.ajustes).values({
			clave: 'canal',
			valor: {
				panel: 'http://localhost:9',
				nodo: `${P}-nodo`,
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
		await db.insert(s.sensores).values({
			id: SENSOR,
			nombre: SENSOR,
			claveHash: `x-${SENSOR}`,
			ultimoLatido: new Date()
		});
		cuerpos = [];
		vi.stubGlobal('fetch', panelDeMentira);
	});
	afterEach(() => vi.unstubAllGlobals());
	afterAll(limpiar);

	it('sin licencia ni trampas de pago, no va', async () => {
		await trampa('ssh', 'cowrie', 'comprobada');
		await latir();
		expect(cuerpos.at(-1)).not.toHaveProperty('licencia');
	});

	it('con licencia: su huella y solo los módulos de pago que corren', async () => {
		await db
			.insert(s.ajustes)
			.values({ clave: 'licencia', valor: { licencia: TEXTO, firma: 'x' } });
		await trampa('rdp-1', 'rdp', 'comprobada');
		await trampa('rdp-2', 'rdp', 'comprobada');
		await trampa('ssh', 'cowrie', 'comprobada');
		await trampa('mysql', 'mysql', 'por-colocar');
		await latir();
		expect(cuerpos.at(-1)?.licencia).toEqual({ huella: huellaTexto(TEXTO), modulos: ['rdp'] });
	});

	it('también en el latido mínimo', async () => {
		await db
			.insert(s.ajustes)
			.values({ clave: 'licencia', valor: { licencia: TEXTO, firma: 'x' } });
		await guardarLatidoMinimo(QUIEN, true);
		await latir();
		const l = cuerpos.at(-1)!;
		expect(l.minimo).toBe(true);
		expect(l.licencia).toEqual({ huella: huellaTexto(TEXTO), modulos: [] });
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Un nodo instalado con CONSOLA_NACE_CERRADA=2 nace restringido (por defecto nace abierto), sin base de datos y sin máquina virtual. Es la mitad de
 * consola de una prueba que tiene otra mitad en Go: los ficheros de
 * sensor/internal/actualizador/testdata/acceso-consola/*.json fijan, por escenario, el
 * entorno que deja el instalador en el .env del nodo, lo que la consola contesta al
 * actualizador (paraElCortafuegos, lo que sirve /api/actualizador/acceso) y lo que el
 * actualizador le pide al cortafuegos (acceso_nace_cerrada_test.go lo comprueba). Si una
 * mitad cambia sin la otra, falla una de las dos.
 *
 * La base se sustituye por una vacía (sin ajuste guardado = el estado de un nodo recién
 * instalado). Con base de verdad lo mismo lo cubre acceso-base.spec.ts.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));
vi.mock('./db', async () => ({
	db: { select: () => ({ from: () => ({ where: async () => [] }) }) },
	schema: await import('./db/schema')
}));

const DIR = join(
	import.meta.dirname,
	'../../../../../sensor/internal/actualizador/testdata/acceso-consola'
);
type Escenario = {
	descripcion: string;
	entorno: Record<string, string>;
	respuesta: { estado: string; redes: string[]; huella: string };
	pedido: { abierta: boolean; redes: string[] };
	entran: string[];
	noEntran: string[];
};
const escenarios = readdirSync(DIR)
	.filter((f) => f.endsWith('.json'))
	.sort()
	.map((f) => [f, JSON.parse(readFileSync(join(DIR, f), 'utf8')) as Escenario] as const);

const VARIABLES = [
	'CONSOLA_ACCESO',
	'CONSOLA_NACE_CERRADA',
	'SENSOR_LOCAL_RED',
	'CONSOLA_ACCESO_PROPUESTA'
];

describe('un nodo instalado con la marca nace restringido (mitad de consola)', async () => {
	const a = await import('./acceso');
	afterEach(() => {
		for (const v of VARIABLES) delete process.env[v];
		a._olvidarAcceso(true);
	});

	it('están los escenarios que enseñan los dos casos: nodo nuevo y nodo de antes', () => {
		const nombres = escenarios.map(([f]) => f);
		expect(nombres).toContain('nodo-nuevo.json');
		expect(nombres).toContain('nodo-de-antes.json');
	});

	for (const [fichero, e] of escenarios) {
		it(`${fichero}: lo que contesta la consola es lo fijado y quien entra, el que debe`, async () => {
			for (const v of VARIABLES) delete process.env[v];
			Object.assign(process.env, e.entorno);
			a._olvidarAcceso(true);
			const r = await a.paraElCortafuegos();
			const { huella, ...sinHuella } = r;
			expect(sinHuella).toEqual({ estado: e.respuesta.estado, redes: e.respuesta.redes });
			expect(huella).toBe(
				a.huellaLista({ estado: r.estado, entradas: r.redes.map((red) => ({ red, nota: '' })) })
			);
			const acceso = await a.leerAcceso();
			for (const ip of e.entran) expect(a.puedeEntrar(ip, acceso, false), `entra ${ip}`).toBe(true);
			for (const ip of e.noEntran)
				expect(a.puedeEntrar(ip, acceso, false), `no entra ${ip}`).toBe(false);
		});
	}
});

// La IP propuesta sale de la sesión SSH del que instala. Con sudo la variable está en un
// proceso padre; sin sudo (root por SSH con la orden en la misma línea: Ansible, un guion),
// en el propio instalador. En la VM limpia del 2026-12-06 ese caso dejaba la propuesta vacía
// y la consola nacía cerrada también para quien acababa de instalar.
describe('la IP de la sesión SSH del instalador', () => {
	const NODO = join(import.meta.dirname, '../../../../../despliegue/nodo');
	for (const guion of ['instalar.sh', 'asistente.sh']) {
		it(`${guion}: la coge de su propio entorno si la tiene`, async () => {
			const { execFileSync } = await import('node:child_process');
			const texto = readFileSync(join(NODO, guion), 'utf8');
			const funcion = /^ip_ssh\(\) \{\n[\s\S]*?\n\}\n/m.exec(texto)?.[0];
			expect(funcion, 'la función ip_ssh').toBeTruthy();
			const sale = (entorno: Record<string, string>) =>
				execFileSync('bash', ['-c', `${funcion}\nip_ssh`], {
					env: { PATH: process.env.PATH ?? '', ...entorno },
					encoding: 'utf8'
				}).trim();
			expect(sale({ SSH_CLIENT: '203.0.113.7 50123 22' })).toBe('203.0.113.7');
		});
	}
});

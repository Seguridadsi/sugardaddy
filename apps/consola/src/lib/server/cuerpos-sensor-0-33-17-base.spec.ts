// SPDX-License-Identifier: AGPL-3.0-only
/*
 * «Cuerpo real del sensor 0.33.17»: lo que los agentes ya instalados mandan a la consola, con la
 * forma de los structs de sensor/ (despliegue.Estado, motor.Descripcion, salud.Muestra,
 * actualizador.InformeCopias), en su caso MÁS GRANDE posible, por las rutas de verdad. Fija que
 * los topes de entrada de la consola (cuerpo-json.ts: 4 MiB, 20 niveles, 100 000 claves) no
 * rechazan nada que un sensor o un actualizador de 0.30 a 0.33.17 mande de verdad.
 *
 * Los tamaños máximos salen del emisor:
 *   - estado: TopeTrampasPlan = 1000 trampas (sensor/internal/consola) con su Estado
 *     {id, donde, codigo, avisos}; «donde» con un error del motor de cientos de bytes;
 *   - salud: una Trampa por contenedor agrupado, hasta las mismas 1000, cada minuto;
 *   - copias: InformeCopias.Remotas lleva TODO lo que hay en el destino (nombre y bytes);
 *   - auditd: TopeEventosAuditd = 200 eventos por vuelta.
 * Contra una base de datos de verdad (DATABASE_URL de .env); sin ella, se salta.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { borrarAuditoriaDePrueba } from './db/pruebas-auditoria';
import { LIMITES_ENTRADA, excedeForma, leerJson } from './cuerpo-json';

let hayBase = false;
try {
	for (const l of readFileSync('.env', 'utf8').split('\n')) {
		const m = l.match(/^([A-Z_]+)=(.*)$/);
		if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^"|"$/g, '');
	}
	hayBase = !!process.env.DATABASE_URL;
} catch {
	hayBase = false;
}
const TOKEN_ACTUALIZADOR = 'zz-compat-0-33-17-actualizador-token-largo-0123456789';
process.env.ACTUALIZADOR_TOKEN = TOKEN_ACTUALIZADOR;
vi.mock('#lib/server/entorno.ts', () => ({ env: process.env }));
vi.mock('$app/env', () => ({ building: false, dev: true }));

const { db, schema: s } = hayBase ? await import('./db') : ({} as never);
const { crearSensor } = hayBase ? await import('./gestion') : ({} as never);
const rutaEstado = hayBase ? await import('../../routes/api/sensor/estado/+server') : null;
const rutaSalud = hayBase ? await import('../../routes/api/sensor/salud/+server') : null;
const rutaCopias = hayBase ? await import('../../routes/api/actualizador/copias/+server') : null;
const { eq, inArray, like } = await import('drizzle-orm');

const QUIEN = 'zz-prueba-cuerpos-0-33-17';
const ID = 'zz-cuerpo-1';
const CLAVES_COPIAS = ['copias-destino', 'copias-estado'];
let token = '';

const TEXTO_MOTOR =
	'Error response from daemon: driver failed programming external connectivity on endpoint ' +
	'sugardaddy-trampa-ssh-0001 (3f1c0b5e2a9d4c7b8e6f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d): ' +
	'Bind for 0.0.0.0:22 failed: port is already allocated; retrying in 30s with a new port';

/* despliegue.Estado como lo serializa Go (omitempty en codigo y avisos). */
const estadoGo = (i: number) => ({
	id: `trampa-${String(i).padStart(4, '0')}-ssh-honeypot`,
	donde: `error: ${TEXTO_MOTOR}`.slice(0, 600),
	codigo: 'motor.puerto-ocupado',
	avisos: ['disco.sin-loop', 'catalogo.retirada', 'salida.restringida']
});

/* motor.Descripcion con todos sus campos. */
const motorGo = {
	tipo: 'docker',
	modo: 'rootful',
	version: '27.5.1',
	api: '1.47',
	apiMotor: '1.47',
	apiMinima: '1.24',
	so: 'linux',
	arquitectura: 'amd64',
	kernel: '6.8.0-1017-azure',
	sistema: 'Ubuntu 24.04.1 LTS',
	cgroups: 'v2',
	cgroupDriver: 'systemd',
	seguridad: ['seccomp', 'cgroupns', 'rootless-off', 'apparmor'],
	memoria: 16_700_000_000,
	cpus: 8,
	almacenamiento: 'overlay2',
	pasarelas: ['172.18.0.1', '172.19.0.1']
};

/* sensor.hechos(): los hechos que manda un 0.33.17 con puertos ocupados de sobra. */
const hechosGo = {
	'sensor.toques': { valor: true },
	'sensor.escuchaPorTrampa': { valor: true },
	'red.ipOrigenReal': { valor: true, motivo: '' },
	'motor.clone3': { valor: true, motivo: '' },
	'motor.aislamiento': { valor: true, motivo: '' },
	'disco.trampas': { valor: true, motivo: '' },
	'puertos.ocupados': { valor: Array.from({ length: 4000 }, (_, i) => 1024 + i) },
	'red.direcciones': { valor: ['10.0.0.4', '172.18.0.1', 'fe80::1'] },
	'red.ipPublica': { valor: '203.0.113.7' },
	'proxy.presente': { valor: false }
};

const peticion = (ruta: string, cuerpo: string, autorizacion: string) =>
	new Request(`http://consola${ruta}`, {
		method: 'POST',
		headers: { authorization: `Bearer ${autorizacion}`, 'content-type': 'application/json' },
		body: cuerpo
	});

describe('forma de los cuerpos del peor caso (sin base)', () => {
	it('un estado de 1000 trampas con errores largos cabe en los topes con holgura', async () => {
		const cuerpo = JSON.stringify({
			trampas: Array.from({ length: 1000 }, (_, i) => estadoGo(i)),
			motor: motorGo,
			hechos: hechosGo
		});
		expect(cuerpo.length).toBeLessThan(LIMITES_ENTRADA.bytes / 2);
		expect(excedeForma(cuerpo, LIMITES_ENTRADA)).toBeNull();
		const leido = await leerJson(
			new Request('http://x/', { method: 'POST', body: cuerpo, duplex: 'half' } as RequestInit)
		);
		expect(leido.trampas).toHaveLength(1000);
	});

	it('un lote de auditd de 200 eventos (TopeEventosAuditd) cabe de sobra', async () => {
		const evento = (i: number) => ({
			cuando: '2026-12-05T10:00:00Z',
			serie: String(100000 + i),
			categoria: 'docker',
			tipo: 'SYSCALL',
			usuario: 'root',
			programa: '/usr/bin/docker',
			ruta: '/var/lib/docker/containers/' + 'a'.repeat(64) + '/hostconfig.json',
			exito: 'yes'
		});
		const cuerpo = JSON.stringify({
			eventos: Array.from({ length: 200 }, (_, i) => evento(i)),
			omitidos: 12_000,
			saltado: true
		});
		expect(cuerpo.length).toBeLessThan(LIMITES_ENTRADA.bytes / 10);
		expect(excedeForma(cuerpo, LIMITES_ENTRADA)).toBeNull();
	});
});

describe.skipIf(!hayBase)('cuerpos reales del sensor 0.33.17 por las rutas de verdad', () => {
	let previos: (typeof s.ajustes.$inferSelect)[] = [];
	beforeAll(async () => {
		await db.delete(s.sensores).where(like(s.sensores.id, 'zz-cuerpo%'));
		await db.delete(s.destinos).where(like(s.destinos.id, 'zz-cuerpo%'));
		token = (await crearSensor(QUIEN, {
			id: ID,
			nombre: 'Sensor cuerpos',
			red: null,
			vlan: null
		}))!;
		previos = await db.select().from(s.ajustes).where(inArray(s.ajustes.clave, CLAVES_COPIAS));
	});
	afterAll(async () => {
		await db.delete(s.ajustes).where(inArray(s.ajustes.clave, CLAVES_COPIAS));
		if (previos.length) await db.insert(s.ajustes).values(previos);
		await db.delete(s.destinos).where(like(s.destinos.id, 'zz-cuerpo%'));
		await db.delete(s.sensores).where(like(s.sensores.id, 'zz-cuerpo%'));
		await borrarAuditoriaDePrueba(db, eq(s.auditoria.quien, QUIEN));
	});

	it('POST /api/sensor/estado: 1000 trampas, motor y hechos completos', async () => {
		const cuerpo = JSON.stringify({
			trampas: Array.from({ length: 1000 }, (_, i) => estadoGo(i)),
			motor: motorGo,
			hechos: hechosGo
		});
		const r = await rutaEstado!.POST({
			request: peticion('/api/sensor/estado', cuerpo, token)
		} as never);
		expect(r.status).toBe(200);
		const fila = (await db.select().from(s.sensores).where(eq(s.sensores.id, ID)))[0];
		expect(fila.capacidades?.motor?.tipo).toBe('docker');
		expect(fila.capacidades?.hechos['sensor.toques']).toEqual({ valor: true });
	});

	it('POST /api/sensor/estado: el nombre antiguo «senuelos» (sensores anteriores a la 0.8.0)', async () => {
		const cuerpo = JSON.stringify({ senuelos: [estadoGo(1)] });
		const r = await rutaEstado!.POST({
			request: peticion('/api/sensor/estado', cuerpo, token)
		} as never);
		expect(r.status).toBe(200);
	});

	it('POST /api/sensor/salud: 1000 trampas, procesos, cola y todos los campos de salud.Muestra', async () => {
		const muestra = {
			v: 1,
			cuando: new Date().toISOString(),
			cpu: 37.5,
			carga1: 1.25,
			cpus: 8,
			memoria: { total: 16_700_000_000, libre: 9_000_000_000 },
			disco: { total: 250_000_000_000, libre: 120_000_000_000 },
			trampas: Array.from({ length: 1000 }, (_, i) => ({
				id: `trampa-${String(i).padStart(4, '0')}-ssh-honeypot`,
				enMarcha: i % 7 !== 0,
				estado: i % 7 !== 0 ? 'running' : 'exited',
				reinicios: i % 5,
				desde: '2026-12-05T08:00:00Z',
				sinMemoria: i % 11 === 0,
				sinMemoriaDesde: i % 11 === 0 ? '2026-12-05T09:50:00Z' : undefined
			})),
			cola: { pendiente: 4096, tope: 1_000_000_000, sinEntregar: 0, descartando: false },
			procesos: {
				despliegue: { hace: 12, fallos: 0 },
				estado: { hace: 12, fallos: 0 },
				entrega: { hace: 3, fallos: 0 },
				plan: { hace: 12, fallos: 0 }
			}
		};
		const cuerpo = JSON.stringify(muestra);
		expect(cuerpo.length).toBeLessThan(LIMITES_ENTRADA.bytes);
		const r = await rutaSalud!.POST({
			request: peticion('/api/sensor/salud', cuerpo, token)
		} as never);
		expect(r.status).toBe(200);
	});

	it('POST /api/actualizador/copias: el actualizador lista decenas de miles de copias y la consola las acepta', async () => {
		const remotas = Array.from({ length: 40_000 }, (_, i) => ({
			nombre: `sugardaddy-2026${String((i % 12) + 1).padStart(2, '0')}15-${String(100000 + i)}.tar.age`,
			bytes: 123_456_789 + i
		}));
		const informe = {
			huella: 'f'.repeat(64),
			local: {
				nombre: 'sugardaddy-20261205-031500.tar.age',
				bytes: 1234567,
				cuando: '2026-12-05T03:15:00Z'
			},
			subidas: [
				{ nombre: 'sugardaddy-20261205-031500.tar.age', bytes: 1234567, sha256: 'a'.repeat(64) }
			],
			error: '',
			remotas,
			listadas: true,
			bloqueadas: 0,
			avisos: [],
			hechos: { prueba: 'abc' },
			firma: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPRUEBAPRUEBAPRUEBAPRUEBAPRUEBAPRUEBAPRUEBAPRUEB'
		};
		const cuerpo = JSON.stringify(informe);
		/* 40 000 entradas son ~3 MB y 80 000 claves: dentro de los topes, con margen. */
		expect(cuerpo.length).toBeLessThan(LIMITES_ENTRADA.bytes);
		expect(excedeForma(cuerpo, LIMITES_ENTRADA)).toBeNull();
		const r = await rutaCopias!.POST({
			request: peticion('/api/actualizador/copias', cuerpo, TOKEN_ACTUALIZADOR)
		} as never);
		expect(r.status).toBe(200);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import {
	armarDiagnostico,
	garantia,
	limpiarTexto,
	serializarDiagnostico,
	type EntradaDiagnostico
} from './diagnostico-formato';

/* Valores que NO pueden salir en ningún sitio del fichero. */
const ATACANTE_V4 = '203.0.113.77';
const ATACANTE_V6 = '2001:db8:dead:beef::1';
/* Partida para que el escáner de secretos de GitHub no la tome por una clave real. */
const CLAVE = 'sk_' + 'live_AbCdEf0123456789AbCdEf0123456789';
const CORREO = 'victima@empresa-cliente.example';
const SOBRE = 'v1.AAAA1111.BBBB2222.CCCC3333.DDDD4444';

const HOSTIL =
	`connect ${ATACANTE_V4}:443 failed; peer [${ATACANTE_V6}] reset; mail ${CORREO}; ` +
	`password=hunter2 token: ${CLAVE} Authorization: Bearer abc.def.ghi https://user:pw@api.cliente.example/x?k=${CLAVE} ${SOBRE}`;

const base = (): EntradaDiagnostico => ({
	generado: new Date('2026-12-05T10:00:00Z'),
	version: '0.33.17',
	edicion: 'cloud',
	nodo: {
		node: 'v22.1.0',
		plataforma: 'linux-x64',
		arranque: new Date('2026-12-04T10:00:00Z'),
		postgres: 'PostgreSQL 16.4'
	},
	sensores: [
		{
			id: 'sensor-1',
			remoto: true,
			entorno: 'dentro',
			retirado: null,
			ultimoLatido: new Date('2026-12-05T09:59:00Z'),
			version: '0.33.17',
			versionAgente: '0.33.17',
			registroPrivado: true,
			configuracion: {
				version: '12',
				estado: 'fallida',
				detalle: HOSTIL,
				cuando: '2026-12-05T09:00:00Z'
			},
			capacidades: {
				motor: {
					tipo: 'docker',
					version: '27.0',
					so: 'Ubuntu 24.04',
					error: HOSTIL,
					ipSecreta: ATACANTE_V4
				},
				hechos: {
					'red.ipOrigenReal': { valor: ATACANTE_V4, motivo: 'origen.directo' } as {
						motivo?: string;
					}
				},
				cuando: '2026-12-05T08:00:00Z'
			}
		}
	],
	muestras: [
		{
			sensor: 'sensor-1',
			cuando: new Date('2026-12-05T09:59:30Z'),
			cpu: 12.5,
			carga1: 0.4,
			cpus: 4,
			memoriaTotal: 1000,
			memoriaLibre: 250,
			discoTotal: 2000,
			discoLibre: 1000,
			colaPendiente: 0,
			colaSinEntregar: 0,
			colaDescartando: false,
			reloj: 1,
			trampas: [{ id: 'ssh-1', enMarcha: true, estado: `running ${ATACANTE_V4}`, reinicios: 0 }],
			procesos: { plan: { hace: 20, fallos: 0 } }
		}
	],
	trampas: [
		{
			id: 'ssh-1',
			modulo: 'cowrie',
			tipo: 'contenedor',
			sensor: 'sensor-1',
			activo: true,
			via: 'contenedor',
			ejecutor: 'contenedor@1',
			colocacion: 'comprobada',
			colocacionMotivo: null,
			colocacionCuando: null,
			comprobada: new Date('2026-12-05T01:00:00Z'),
			/* campos que la fila real tiene y el paquete nunca debe copiar */
			...({
				parametros: { password: CLAVE, banner: ATACANTE_V4 },
				donde: '10.9.8.7',
				nombre: CORREO
			} as object)
		}
	],
	ejecuciones: [
		{
			respuesta: 'bloquear-ip',
			modo: 'automatica',
			estado: 'fallida',
			motivo: HOSTIL,
			cuando: new Date('2026-12-05T09:30:00Z'),
			retirada: null
		},
		/* objetivo y evento existen en la fila real */
		...[
			{
				respuesta: 'cortar-host',
				modo: 'aprobacion',
				estado: 'ejecutada',
				motivo: null,
				cuando: new Date('2026-12-05T09:00:00Z'),
				retirada: null,
				...({ objetivo: ATACANTE_V4, evento: 'e-1' } as object)
			}
		]
	],
	salidas: [
		{
			id: '3f2c0e1a-0000-4000-8000-000000000001',
			tipo: 'webhook',
			activa: true,
			enviados: 10,
			fallosSeguidos: 3,
			ultimoEnvio: null,
			ultimoError: HOSTIL,
			ultimoErrorCuando: new Date('2026-12-05T09:40:00Z'),
			...({
				configuracion: { url: 'https://hook.cliente.example/' },
				secretosCifrados: SOBRE,
				nombre: 'SIEM de ' + CORREO
			} as object)
		}
	],
	avisosSalud: [
		{
			clave: 'disco:sensor-1',
			codigo: 'salud.disco-casi-lleno',
			desde: new Date('2026-12-05T08:00:00Z')
		}
	]
});

describe('limpiarTexto', () => {
	it('quita IP, correo, URL, claves y cabeceras', () => {
		const t = limpiarTexto(HOSTIL, 2000)!;
		for (const x of [
			ATACANTE_V4,
			ATACANTE_V6,
			CORREO,
			CLAVE,
			'hunter2',
			'abc.def.ghi',
			'api.cliente.example',
			SOBRE
		])
			expect(t, x).not.toContain(x);
		expect(t).toContain('connect');
	});

	it('quita cookies, claves con nombre corto, hashes y JWT, también cortos', () => {
		const t = limpiarTexto(
			'Cookie: sd_sesion=CENTINELA1; x=1 | Set-Cookie: sid=CENTINELA2; Path=/ | pass: CENTINELA3 | ' +
				'pwd=CENTINELA4 | hash=CENTINELA5 | eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.CENTINELA6 | ' +
				'PGPASSWORD=CENTINELA7 | DATABASE_URL=postgres://u:CENTINELA8@h/db',
			2000
		)!;
		expect(t).not.toMatch(/CENTINELA\d/);
		expect(t).not.toContain('eyJhbGci');
	});

	it('deja pasar versiones y horas', () => {
		expect(limpiarTexto('node 0.33.17 at 10:30:45 failed')).toBe('node 0.33.17 at 10:30:45 failed');
	});

	it('recorta, quita controles y devuelve null sin texto', () => {
		expect(limpiarTexto('a'.repeat(500))!.length).toBeLessThanOrEqual(300);
		expect(limpiarTexto('a\u0000b\nc')).toBe('a b c');
		expect(limpiarTexto('')).toBeNull();
		expect(limpiarTexto(42)).toBeNull();
	});

	it('IPv6 y mapeadas, y la última red las limpia en el JSON', () => {
		expect(limpiarTexto('from ::ffff:10.1.2.3 and fe80::1')).not.toMatch(/10\.1\.2\.3|fe80/);
		expect(garantia('{"x":"1.2.3.4","v":"0.33.17"}')).toBe('{"x":"[ip]","v":"0.33.17"}');
	});
});

describe('armarDiagnostico: lo que nunca sale', () => {
	const json = serializarDiagnostico(armarDiagnostico(base()));

	it('ningún valor sensible, ni de campos que el paquete no nombra', () => {
		for (const x of [
			ATACANTE_V4,
			ATACANTE_V6,
			CLAVE,
			CORREO,
			SOBRE,
			'hunter2',
			'10.9.8.7',
			'hook.cliente.example',
			'api.cliente.example',
			'SIEM de',
			'banner',
			'secretosCifrados',
			'parametros'
		])
			expect(json, x).not.toContain(x);
	});

	it('es JSON válido y lleva lo que soporte necesita', () => {
		const d = JSON.parse(json);
		expect(d.format).toBe('sugardaddy-diagnostics/1');
		expect(d.node).toMatchObject({ version: '0.33.17', edition: 'cloud' });
		expect(d.sensors[0]).toMatchObject({ id: 'sensor-1', remote: true, agentVersion: '0.33.17' });
		expect(d.sensors[0].health).toMatchObject({
			memoryUsed: 0.75,
			diskUsed: 0.5,
			cpuPercent: 12.5
		});
		expect(d.sensors[0].capabilities.facts).toEqual({ 'red.ipOrigenReal': 'origen.directo' });
		expect(d.decoys[0]).toMatchObject({ id: 'ssh-1', module: 'cowrie', placement: 'comprobada' });
		expect(d.orders.responses.map((r: { response: string }) => r.response)).toEqual([
			'bloquear-ip',
			'cortar-host'
		]);
		expect(d.errors.map((e: { source: string }) => e.source).sort()).toEqual([
			'output',
			'response',
			'sensor-configuration'
		]);
		expect(d.healthAlerts[0]).toMatchObject({ code: 'salud.disco-casi-lleno' });
	});

	it('las filas no se vuelcan: solo las claves del paquete', () => {
		const d = JSON.parse(json);
		expect(Object.keys(d.decoys[0]).sort()).toEqual(
			[
				'active',
				'executor',
				'id',
				'module',
				'path',
				'placement',
				'placementAt',
				'placementReason',
				'sensor',
				'type',
				'verifiedAt'
			].sort()
		);
		expect(Object.keys(d.orders.responses[0]).sort()).toEqual([
			'at',
			'mode',
			'reason',
			'response',
			'state',
			'undone'
		]);
		expect(Object.keys(d.outputs[0]).sort()).toEqual([
			'active',
			'consecutiveFailures',
			'id',
			'lastSentAt',
			'sent',
			'type'
		]);
	});

	it('un identificador raro no entra tal cual', () => {
		const e = base();
		e.trampas[0].id = `ssh ${ATACANTE_V4} x`;
		const d = JSON.parse(serializarDiagnostico(armarDiagnostico(e)));
		expect(d.decoys[0].id).toBe('[invalid-id]');
	});

	it('los nombres de sensores y trampas solo salen si se pide, y limpios', () => {
		const e = base();
		e.sensores[0].nombre = `Sede ${ATACANTE_V4} ${CORREO}`;
		e.trampas[0].nombre = 'SSH sede norte';
		const sin = serializarDiagnostico(armarDiagnostico(e));
		expect(sin).not.toContain('Sede');
		expect(sin).not.toContain('sede norte');
		expect(JSON.parse(sin).includesNames).toBe(false);
		const con = armarDiagnostico(e, { nombres: true });
		expect(con.includesNames).toBe(true);
		expect(con.sensors[0].name).toBe('Sede [ip] [email]');
		expect(con.decoys[0].name).toBe('SSH sede norte');
		expect(serializarDiagnostico(con)).not.toContain(ATACANTE_V4);
	});

	it('acota las listas', () => {
		const e = base();
		e.ejecuciones = Array.from({ length: 300 }, () => ({ ...e.ejecuciones[0] }));
		const d = armarDiagnostico(e);
		expect(d.orders.responses.length).toBe(50);
		expect(d.errors.length).toBe(50);
	});
});

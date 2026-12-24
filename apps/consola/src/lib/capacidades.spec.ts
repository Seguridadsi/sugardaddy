// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { avisosSensor, resumenMotor } from './capacidades';

const motor = {
	tipo: 'docker',
	modo: 'rootful',
	version: '27.5.1',
	api: '1.47',
	arquitectura: 'arm64'
};
/* Un motor al día: sin el aviso de piezas atrasadas, que tiene su prueba. */
const aldia = { ...motor, version: '29.9.1', containerd: 'v2.4.2', runc: '1.5.2' };

describe('lo que la consola enseña del motor de cada sensor', () => {
	it('resume el motor en una línea', () => {
		expect(resumenMotor(motor)).toBe('Docker 27.5.1 · rootful · arm64 · API 1.47');
		expect(resumenMotor({ tipo: 'podman', version: '5.2.1', modo: 'rootless' })).toBe(
			'Podman 5.2.1 · rootless'
		);
	});

	it('sin motor, o con su fallo, no hay resumen', () => {
		expect(resumenMotor(null)).toBeNull();
		expect(resumenMotor({ codigo: 'motor.permiso', error: 'x' })).toBeNull();
	});

	it('un sensor 0.12 o 0.13.0 no cuenta nada y no tiene avisos', () => {
		expect(avisosSensor(null)).toEqual([]);
		expect(avisosSensor({ motor: aldia, hechos: {} })).toEqual([]);
	});

	it('un fallo general del motor es un error con su código y el texto del sensor', () => {
		const [a] = avisosSensor({
			motor: {
				codigo: 'motor.permiso',
				error:
					'el sensor no tiene permiso para usar el motor de contenedores por /var/run/docker.sock: revisa los permisos del socket'
			},
			hechos: {}
		});
		expect(a).toMatchObject({ codigo: 'motor.permiso', gravedad: 'error' });
		expect(a.titulo).toMatch(/permission/);
		expect(a.texto).toMatch(/^El sensor no tiene permiso .* socket\. Until this is fixed/);
	});

	it('un código de motor que esta consola no conoce también se enseña', () => {
		const [a] = avisosSensor({ motor: { codigo: 'motor.nuevo', error: 'algo raro.' }, hechos: {} });
		expect(a).toMatchObject({ codigo: 'motor.nuevo', gravedad: 'error' });
		expect(a.texto).toMatch(/^Algo raro\. Until this is fixed/);
	});

	it.each([
		['origen.pasarela', /iptables/],
		['origen.desktop', /Docker Desktop/],
		['origen.wsl', /WSL2/],
		['origen.rootless', /rootless/],
		['origen.otro-futuro', /container engine/]
	])('avisa de que las trampas no ven la IP real (%s)', (motivo, explica) => {
		const [a] = avisosSensor({
			motor: aldia,
			hechos: { 'red.ipOrigenReal': { valor: false, motivo } }
		});
		expect(a).toMatchObject({ codigo: motivo, gravedad: 'aviso' });
		expect(a.texto).toMatch(explica);
		expect(a.texto).toMatch(/do not block/);
	});

	it('con la IP real no hay aviso', () => {
		expect(
			avisosSensor({
				motor: aldia,
				hechos: { 'red.ipOrigenReal': { valor: true, motivo: 'origen.real' } }
			})
		).toEqual([]);
	});

	it('un motor que ya no habla ninguna versión comprobada de la API se avisa', () => {
		const [a] = avisosSensor({ motor: { ...aldia, api: '1.60', sinGarantia: true }, hechos: {} });
		expect(a).toMatchObject({ codigo: 'motor.sin-garantia', gravedad: 'aviso' });
		expect(a.texto).toMatch(/1\.60/);
	});

	it('un motor que bloquea clone3 se avisa, sin tumbar el sensor', () => {
		const [a, ...resto] = avisosSensor({
			motor: { ...motor, version: '20.10.9' },
			hechos: { 'motor.clone3': { valor: false, motivo: 'clone3.bloqueado' } }
		});
		expect(resto.map((r) => r.codigo)).toEqual(['motor.atrasado']);
		expect(a).toMatchObject({ codigo: 'clone3.bloqueado', gravedad: 'aviso' });
		expect(a.texto).toMatch(/clone3/);
		expect(a.texto).toMatch(/Update Docker/);
	});

	it('un motor sin seccomp es un error que dice por qué no se pone ninguna trampa', () => {
		const [a] = avisosSensor({
			motor: aldia,
			hechos: {
				'motor.aislamiento': { valor: 'runc-perfiles', motivo: 'aislamiento.sin-seccomp' }
			}
		});
		expect(a).toMatchObject({ codigo: 'aislamiento.sin-seccomp', gravedad: 'error' });
		expect(a.texto).toMatch(/name=seccomp/);
		expect(
			avisosSensor({
				motor: aldia,
				hechos: { 'motor.aislamiento': { valor: 'runc-perfiles', motivo: 'aislamiento.sin-runsc' } }
			})
		).toEqual([]);
	});

	it('un Docker, containerd o runc por debajo del mínimo sin avisos conocidos se avisa', () => {
		const [a, ...resto] = avisosSensor({
			motor: { ...aldia, version: '28.2.2', containerd: '1.7.28', runc: '1.2.5' },
			hechos: {}
		});
		expect(resto).toEqual([]);
		expect(a).toMatchObject({ codigo: 'motor.atrasado', gravedad: 'aviso' });
		expect(a.texto).toMatch(
			/Docker Engine 28\.2\.2 is older than 29\.8\.2; containerd 1\.7\.28 is older than 2\.4\.2; runc 1\.2\.5 is older than 1\.3\.6\./
		);
		expect(avisosSensor({ motor: { ...aldia, runc: '1.2.5' }, hechos: {} })[0]?.texto).toMatch(
			/^runc 1\.2\.5 /
		);
	});

	it('sin containerd ni runc (un sensor anterior), con Podman o con el motor caído no se avisa de versiones', () => {
		expect(avisosSensor({ motor: { ...motor, version: '29.9.1' }, hechos: {} })).toEqual([]);
		expect(avisosSensor({ motor: { tipo: 'podman', version: '4.9.3' }, hechos: {} })).toEqual([]);
		expect(
			avisosSensor({
				motor: { version: '20.10.5', codigo: 'motor.antiguo', error: 'x' },
				hechos: {}
			}).map((a) => a.codigo)
		).toEqual(['motor.antiguo']);
	});

	it('con clone3 disponible no hay aviso', () => {
		expect(
			avisosSensor({
				motor: aldia,
				hechos: { 'motor.clone3': { valor: true, motivo: 'clone3.disponible' } }
			})
		).toEqual([]);
	});

	it('sin disco de tamaño fijo por trampa se avisa con su motivo, sin tumbar el sensor', () => {
		const [a, ...resto] = avisosSensor({
			motor: aldia,
			hechos: { 'disco.trampas': { valor: false, motivo: 'disco.sin-loop' } }
		});
		expect(resto).toEqual([]);
		expect(a).toMatchObject({ codigo: 'disco.sin-loop', gravedad: 'aviso' });
		expect(a.texto).toMatch(/loop devices/);
		expect(a.texto).toMatch(/every 10 seconds/);
		const [b] = avisosSensor({
			motor: aldia,
			hechos: { 'disco.trampas': { valor: false, motivo: 'disco.algo-nuevo' } }
		});
		expect(b).toMatchObject({ codigo: 'disco.algo-nuevo', gravedad: 'aviso' });
		expect(b.texto).toMatch(/helper that mounts the honeypot disks failed/);
	});

	it('cada código de disco del sensor tiene su texto (sensor/internal/discos)', () => {
		const go = readFileSync(
			fileURLToPath(new URL('../../../../sensor/internal/discos/discos.go', import.meta.url)),
			'utf8'
		);
		const codigos = [...go.matchAll(/Codigo\w+\s*=\s*"(disco\.[a-z-]+)"/g)]
			.map((m) => m[1])
			.filter((c) => c !== 'disco.fijo');
		expect(codigos).toContain('disco.sin-espacio');
		const generico = avisosSensor({
			motor: aldia,
			hechos: { 'disco.trampas': { valor: false, motivo: 'disco.error' } }
		})[0].texto;
		expect(generico).toMatch(/sensor log/);
		for (const c of codigos.filter((c) => c !== 'disco.error')) {
			const [a] = avisosSensor({
				motor: aldia,
				hechos: { 'disco.trampas': { valor: false, motivo: c } }
			});
			expect(a.texto, c).not.toBe(generico);
		}
	});

	it('con disco por trampa no hay aviso', () => {
		expect(
			avisosSensor({
				motor: aldia,
				hechos: { 'disco.trampas': { valor: true, motivo: 'disco.fijo' } }
			})
		).toEqual([]);
	});

	it('el error del motor va antes que los avisos', () => {
		const avisos = avisosSensor({
			motor: { codigo: 'motor.inalcanzable', error: 'no responde' },
			hechos: { 'red.ipOrigenReal': { valor: false, motivo: 'origen.pasarela' } }
		});
		expect(avisos.map((a) => a.codigo)).toEqual(['motor.inalcanzable', 'origen.pasarela']);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La cobertura de cumplimiento del nodo: las condiciones del mapeo resueltas
 * con datos (SIEM, respuesta automática, sensor External, lo que depende del
 * cliente), la cuenta por marco, las pistas de lo que falta, las obligaciones
 * y las reglas de redacción (marcos.md §7). Sin base de datos.
 */
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
	AVISO,
	AVISO_EMPLEADOS,
	NOTAS,
	cobertura,
	esCuenta,
	obligaciones,
	resumenMarco,
	type EntradaCobertura,
	type FilaMedida,
	type TrampaEnMarcha
} from './cumplimiento';

const trampa = (x: Partial<TrampaEnMarcha> = {}): TrampaEnMarcha => ({
	id: 't-ssh',
	nombre: 'srv-backup-01',
	modulo: 'ssh-cowrie',
	nombreModulo: 'SSH server',
	clase: 'servicio',
	externa: false,
	reglasAutomaticas: [],
	eventos: 12,
	ultimo: new Date('2026-11-20T10:00:00Z'),
	...x
});
const entrada = (x: Partial<EntradaCobertura> = {}): EntradaCobertura => ({
	trampas: [trampa()],
	respuestas: [],
	siem: [],
	community: false,
	...x
});

const fila = (e: EntradaCobertura, clave: string): FilaMedida => {
	const f = cobertura(e)
		.flatMap((m) => m.filas)
		.find((x) => x.clave === clave);
	if (!f) throw new Error(`no está ${clave}`);
	return f;
};
const parte = (f: FilaMedida, refuerzo: string | null) => {
	const p = f.partes.find((x) => x.refuerzo === refuerzo);
	if (!p) throw new Error(`${f.clave} no tiene ${refuerzo ?? 'base'}`);
	return p;
};

const PROHIBIDO = /\b(complies|comply|compliant|guarantees?|ensures)\b/i;

describe('la cobertura con lo que hay en marcha', () => {
	it('sin nada en marcha, ninguna medida está apoyada y cada parte dice qué la añadiría', () => {
		const marcos = cobertura(entrada({ trampas: [] }));
		expect(marcos.map((m) => m.marco)).toEqual([
			'ens',
			'nis2',
			'reg-2024-2690',
			'iso27001',
			'dora',
			'd3fend',
			'engage'
		]);
		for (const m of marcos) {
			expect(m.apoyadas).toBe(0);
			expect(m.total).toBeGreaterThan(0);
			for (const f of m.filas) {
				expect(f.estado).toBe('sin');
				for (const p of f.partes) expect(p.pista).toMatch(/^Deploying .+ would add support/);
			}
		}
	});

	it('las obligaciones (inventario, CPSTIC) no cuentan como medidas que una trampa apoya', () => {
		const claves = cobertura(entrada()).flatMap((m) => m.filas.map((f) => f.clave));
		for (const c of [
			'ens:op.exp.1',
			'ens:op.acc.1',
			'ens:op.pl.5',
			'reg-2024-2690:12.4',
			'iso27001:5.9'
		])
			expect(claves).not.toContain(c);
	});

	it('un servicio señuelo apoya la base de op.mon.1, con su evidencia', () => {
		const f = fila(entrada(), 'ens:op.mon.1');
		expect(f.estado).toBe('apoyada');
		expect(parte(f, null).contribuyentes[0]).toMatchObject({
			nombre: 'srv-backup-01',
			encaje: 'directo',
			condicion: null
		});
		expect(f.eventos).toBe(12);
		expect(f.ultimo?.toISOString()).toBe('2026-11-20T10:00:00.000Z');
	});

	it('op.mon.3 R1 (correlación) depende del SIEM: sin salida falta, con una se cumple', () => {
		const sin = parte(fila(entrada(), 'ens:op.mon.3'), 'R1');
		expect(sin.estado).toBe('condicional');
		expect(sin.contribuyentes[0].condicion).toMatchObject({
			estado: 'falta',
			texto: 'Needs a SIEM output'
		});

		const con = parte(
			fila(entrada({ siem: [{ nombre: 'SOC Sentinel', tipo: 'sentinel' }] }), 'ens:op.mon.3'),
			'R1'
		);
		expect(con.estado).toBe('apoyada');
		expect(con.pista).toBeNull();
		expect(con.contribuyentes[0].condicion).toMatchObject({ estado: 'cumplida' });
		expect(con.contribuyentes[0].condicion?.detalle).toContain('SOC Sentinel (Microsoft Sentinel)');
	});

	it('en Community el SIEM falta y lo dice: las salidas son de Cloud', () => {
		const p = parte(fila(entrada({ community: true }), 'ens:op.mon.3'), 'R1');
		expect(p.contribuyentes[0].condicion?.detalle).toMatch(/Sugardaddy Cloud/);
	});

	it('op.mon.1 R2 depende de un procedimiento del cliente: no cuenta como apoyada', () => {
		const p = parte(fila(entrada(), 'ens:op.mon.1'), 'R2');
		expect(p.estado).toBe('condicional');
		expect(p.contribuyentes[0].condicion?.estado).toBe('del-cliente');
		expect(p.contribuyentes[0].condicion?.texto).toMatch(/^Depends on you: /);
	});

	it('lo del sensor de internet solo con el entorno External, y ya sin condicional', () => {
		const interna = parte(fila(entrada(), 'ens:op.mon.3'), 'R4');
		expect(interna.estado).toBe('sin');
		expect(interna.pista).toMatch(/sensor marked External/);

		const externa = parte(
			fila(entrada({ trampas: [trampa({ externa: true })] }), 'ens:op.mon.3'),
			'R4'
		);
		expect(externa.estado).toBe('apoyada');
		expect(externa.contribuyentes[0].condicion).toMatchObject({
			estado: 'cumplida',
			texto: 'On an internet-facing sensor'
		});
		/* Un fichero no es un servicio: aunque esté de cara a internet, no suma SENS. */
		const fichero = parte(
			fila(
				entrada({
					trampas: [trampa({ modulo: 'documento-cebo', clase: 'fichero', externa: true })]
				}),
				'ens:op.mon.3'
			),
			'R4'
		);
		expect(fichero.estado).toBe('sin');
	});

	it('la respuesta automática suma op.exp.7 R3 a la trampa que cubre la regla, y la técnica de D3FEND de la respuesta', () => {
		const sin = parte(fila(entrada(), 'ens:op.exp.7'), 'R3');
		expect(sin.estado).toBe('sin');
		expect(sin.pista).toMatch(/automatic response/);

		const e = entrada({
			trampas: [trampa({ reglasAutomaticas: ['Block on SSH'] })],
			respuestas: [
				{
					modulo: 'bloquear-ip',
					nombre: 'Block IP on the firewall',
					reglas: ['Block on SSH'],
					ejecutadas: 3,
					ultima: new Date('2026-11-21T08:00:00Z')
				}
			]
		});
		const r3 = parte(fila(e, 'ens:op.exp.7'), 'R3');
		expect(r3.estado).toBe('apoyada');
		const deLaTrampa = r3.contribuyentes.find((c) => c.tipo === 'trampa');
		expect(deLaTrampa?.condicion).toMatchObject({
			estado: 'cumplida',
			detalle: 'Rule: Block on SSH'
		});
		const itf = fila(e, 'd3fend:D3-ITF');
		expect(itf.estado).toBe('apoyada');
		expect(parte(itf, null).contribuyentes[0]).toMatchObject({
			tipo: 'respuesta',
			nombre: 'Block IP on the firewall',
			eventos: 3
		});
	});

	it('en Community no hay motor de respuesta: una regla en la base no suma nada', () => {
		const e = entrada({
			community: true,
			trampas: [trampa({ reglasAutomaticas: ['Vieja'] })],
			respuestas: [
				{
					modulo: 'bloquear-ip',
					nombre: 'Block IP',
					reglas: ['Vieja'],
					ejecutadas: 0,
					ultima: null
				}
			]
		});
		expect(parte(fila(e, 'ens:op.exp.7'), 'R3').estado).toBe('sin');
		expect(fila(e, 'd3fend:D3-ITF').estado).toBe('sin');
	});

	it('el resumen por marco cuenta solo lo apoyado', () => {
		const vacio = cobertura(entrada({ trampas: [] })).find((m) => m.marco === 'ens')!;
		const ens = cobertura(entrada()).find((m) => m.marco === 'ens')!;
		expect(ens.total).toBe(vacio.total);
		expect(ens.apoyadas).toBe(ens.filas.filter((f) => f.estado === 'apoyada').length);
		expect(ens.apoyadas).toBeGreaterThan(0);
		expect(ens.apoyadas).toBeLessThan(ens.total);
		expect(resumenMarco(ens)).toBe(
			`${ens.apoyadas} of ${ens.total} measures that decoys can help with are supported by what is running now`
		);
	});

	it('lo propio de un módulo sale solo con ese módulo, con su nombre en la pista', () => {
		const nombres = new Map([['cookie-sesion-cebo', 'Decoy session cookie']]);
		const sin = cobertura(entrada(), nombres)
			.flatMap((m) => m.filas)
			.find((f) => f.clave === 'd3fend:D3-DST')!;
		expect(sin.estado).toBe('sin');
		expect(sin.partes[0].pista).toContain('the Decoy session cookie decoy');
		const con = fila(
			entrada({ trampas: [trampa({ modulo: 'cookie-sesion-cebo', clase: 'token' })] }),
			'd3fend:D3-DST'
		);
		expect(con.estado).toBe('apoyada');
	});
});

describe('las obligaciones que crea la trampa', () => {
	it('inventario (op.exp.1, 12.4, 5.9), cuentas (op.acc.1) y el aviso a la plantilla, con enlaces a la consola', () => {
		const o = obligaciones(entrada());
		expect(o.map((x) => x.id)).toEqual([
			'ens-op-exp-1',
			'reg-12-4',
			'iso-5-9',
			'ens-op-acc-1',
			'aviso-empleados'
		]);
		expect(o[0].enlaces.map((e) => e.href)).toContain('/decoys/placements/csv');
		expect(o[0].estado).toBe('1 honeypot is running on this node.');
		expect(o[3].estado).toBe('No decoy account or credential is running right now.');
	});

	it('cuenta como cuenta lo de AD y las credenciales, no los ficheros que se siembran como token', () => {
		expect(esCuenta({ modulo: 'usuario-ad-cebo', clase: 'token' })).toBe(true);
		expect(esCuenta({ modulo: 'clave-ssh', clase: 'token' })).toBe(true);
		expect(esCuenta({ modulo: 'ssh-cowrie', clase: 'servicio' })).toBe(false);
		expect(esCuenta({ modulo: 'documento-cebo', clase: 'fichero' })).toBe(false);
		expect(esCuenta({ modulo: 'carpeta-cebo', clase: 'token' })).toBe(false);
		const o = obligaciones({
			trampas: [trampa(), trampa({ id: 'ad', modulo: 'usuario-ad-cebo', clase: 'token' })]
		});
		expect(o[3].estado).toBe('1 decoy account or credential is running.');
	});
});

describe('reglas de redacción (marcos.md §7)', () => {
	it('el aviso: ayuda y aporta evidencias, no certifica', () => {
		expect(AVISO).toMatch(/^Helps meet .* does not by itself certify compliance\./);
	});

	it('ningún texto de la cobertura dice que se cumple ni lo garantiza', () => {
		const e = entrada({
			trampas: [trampa({ externa: true, reglasAutomaticas: ['R'] })],
			siem: [{ nombre: 'S', tipo: 'syslog' }]
		});
		const textos = [
			AVISO,
			AVISO_EMPLEADOS,
			...Object.values(NOTAS),
			...obligaciones(e).flatMap((o) => [o.titulo, o.texto, o.estado, ...o.medidas]),
			...[e, entrada({ trampas: [] })].flatMap((x) =>
				cobertura(x).flatMap((m) => [
					resumenMarco(m),
					...m.filas.flatMap((f) =>
						f.partes.flatMap((p) => [
							p.pista ?? '',
							...p.contribuyentes.flatMap((c) => [
								c.aporta,
								c.condicion?.texto ?? '',
								c.condicion?.detalle ?? ''
							])
						])
					)
				])
			)
		];
		for (const t of textos) expect(t, t).not.toMatch(PROHIBIDO);
	});

	it('la página y el informe tampoco', () => {
		const raiz = fileURLToPath(new URL('../../', import.meta.url));
		for (const f of [
			'routes/compliance/+page.svelte',
			'lib/server/cumplimiento-informe.ts',
			'lib/server/cumplimiento.ts'
		]) {
			/* En Community el informe no viaja (construir-community.sh). */
			if (!existsSync(raiz + f)) continue;
			/* Sin comentarios: en ellos se cita lo que no se debe decir. */
			const texto = readFileSync(raiz + f, 'utf8')
				.replace(/\/\*[\s\S]*?\*\//g, '')
				.replace(/<!--[\s\S]*?-->/g, '');
			expect(texto, f).not.toMatch(PROHIBIDO);
		}
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La renovación de las listas de ThreatDefence entre versiones, sin base: los ajustes y la
 * auditoría van a memoria (_probar). Firma mala, lista vieja, demasiado grande, sin conexión,
 * el escalón de cada nodo y el 304 del registro.
 */
import { createPrivateKey, sign } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
	firmarDelegacion,
	generarClaves,
	huellaListasAgentes,
	leerConfianza,
	MSP_REGISTRO,
	type ListasAgentes
} from '@sugardaddy/canal';
import imagen from './listas.json';
import { _volverAImagen, consolaEn, fuenteListas } from './listas';
import {
	_probar,
	cargarGuardadas,
	ESCALON_MS,
	MAX_RESPUESTA,
	PAUSA_FALLO_MS,
	porCanal,
	porRegistro,
	retardoDe,
	type Almacen
} from './sincronizar';

const firmar = (privada: string, texto: string) =>
	sign(
		null,
		Buffer.from(texto),
		createPrivateKey({ key: Buffer.from(privada, 'base64'), format: 'der', type: 'pkcs8' })
	).toString('base64');

const base = imagen as unknown as ListasAgentes;
const NUEVA_IP = '9.9.9.9';
function listas(fecha: string, commit = 'b'.repeat(40)): string {
	return JSON.stringify({
		...base,
		fuente: { ...base.fuente, commit, fecha },
		emitida: '2026-12-11T10:00:00Z',
		consolas: { ...base.consolas, [NUEVA_IP]: ['HexStrike', 8888, '2026-11-30'] }
	});
}

const panel = generarClaves();
const porPanel = (texto: string, clave = panel.privada) =>
	JSON.stringify({ lista: texto, firma: firmar(clave, texto) });
const responder = (cuerpo: string, init?: ResponseInit) => async () => new Response(cuerpo, init);

let ajustes: Map<string, unknown>;
let auditoria: { accion: string; detalle: Record<string, unknown> }[];
const memoria: Almacen = {
	async leer<T>(c: string) {
		return (ajustes.get(c) as T | undefined) ?? null;
	},
	async poner(c, v) {
		ajustes.set(c, structuredClone(v));
	},
	async auditar(_q, accion, detalle) {
		auditoria.push({ accion, detalle });
	}
};

beforeEach(() => {
	ajustes = new Map();
	auditoria = [];
	_probar(memoria);
	_volverAImagen();
});
afterEach(() => {
	_probar(null);
	_volverAImagen();
});

/* Un nodo cuyo escalón ya ha pasado: emitida hace más de ESCALON_MS. */
const NODO = 'nodo-de-prueba';
const info = (texto: string, emitida = '2026-01-01T00:00:00Z') => ({
	huella: huellaListasAgentes(texto),
	emitida
});

describe('por el canal', () => {
	it('una más nueva y bien firmada se usa, se guarda y sobrevive a un reinicio', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		const r = await porCanal({
			nodo: NODO,
			info: info(t),
			claves: [panel.publica],
			pedir: responder(porPanel(t))
		});
		expect(r).toEqual({ resultado: 'adoptada' });
		expect(consolaEn(NUEVA_IP)?.agente).toBe('HexStrike');
		expect(fuenteListas()).toMatchObject({ origen: 'canal', commit: 'b'.repeat(40) });
		expect(auditoria.map((a) => a.accion)).toEqual(['ThreatDefence lists updated']);
		_volverAImagen();
		expect(consolaEn(NUEVA_IP)).toBeNull();
		await cargarGuardadas();
		expect(consolaEn(NUEVA_IP)?.agente).toBe('HexStrike');
	});

	it('la misma huella no se vuelve a pedir', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		let pedidas = 0;
		const pedir = async () => {
			pedidas++;
			return new Response(porPanel(t));
		};
		await porCanal({ nodo: NODO, info: info(t), claves: [panel.publica], pedir });
		const r = await porCanal({ nodo: NODO, info: info(t), claves: [panel.publica], pedir });
		expect(r.resultado).toBe('sin-cambios');
		expect(pedidas).toBe(1);
	});

	it('firma mala: no se usa, se apunta una vez y se reintenta pasada la pausa', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		const otra = generarClaves();
		let pedidas = 0;
		const pedir = async () => {
			pedidas++;
			return new Response(porPanel(t, otra.privada));
		};
		const o = { nodo: NODO, info: info(t), claves: [panel.publica], pedir };
		expect(await porCanal(o)).toEqual({
			resultado: 'rechazada',
			motivo: 'list not signed by Central'
		});
		expect(consolaEn(NUEVA_IP)).toBeNull();
		expect(await porCanal(o)).toEqual({ resultado: 'sin-cambios' });
		expect(pedidas).toBe(1);
		expect(await porCanal({ ...o, ahora: Date.now() + PAUSA_FALLO_MS + 1 })).toMatchObject({
			resultado: 'rechazada'
		});
		expect(pedidas).toBe(2);
		expect(auditoria.filter((a) => a.accion === 'ThreatDefence lists rejected')).toHaveLength(1);
	});

	it('otra cosa que lo que anunciaba el estado firmado: no', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		const otro = listas('2026-12-12T00:00:00Z');
		expect(
			await porCanal({
				nodo: NODO,
				info: info(t),
				claves: [panel.publica],
				pedir: responder(porPanel(otro))
			})
		).toMatchObject({ resultado: 'rechazada' });
		expect(consolaEn(NUEVA_IP)).toBeNull();
	});

	it('más vieja que la de la imagen: se queda la de la imagen', async () => {
		const t = listas('2026-01-01T00:00:00Z');
		expect(
			await porCanal({
				nodo: NODO,
				info: info(t),
				claves: [panel.publica],
				pedir: responder(porPanel(t))
			})
		).toEqual({ resultado: 'vieja' });
		expect(consolaEn(NUEVA_IP)).toBeNull();
		expect(fuenteListas()?.origen).toBe('imagen');
		expect(ajustes.has('listas-agentes')).toBe(false);
	});

	it('más vieja que una ya bajada: no la sustituye', async () => {
		const nueva = listas('2026-12-11T00:00:00Z');
		await porCanal({
			nodo: NODO,
			info: info(nueva),
			claves: [panel.publica],
			pedir: responder(porPanel(nueva))
		});
		const menos = listas('2026-12-09T00:00:00Z', 'c'.repeat(40));
		expect(
			await porCanal({
				nodo: NODO,
				info: info(menos),
				claves: [panel.publica],
				pedir: responder(porPanel(menos))
			})
		).toEqual({ resultado: 'vieja' });
		expect(fuenteListas()?.commit).toBe('b'.repeat(40));
	});

	it('demasiado grande, por Content-Length o al leer: no se lee entera ni se usa', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		const grande = async () =>
			new Response('x', { headers: { 'content-length': String(MAX_RESPUESTA + 1) } });
		expect(
			await porCanal({ nodo: NODO, info: info(t), claves: [panel.publica], pedir: grande })
		).toEqual({ resultado: 'rechazada', motivo: 'the list is too large' });
		const trozo = new Uint8Array(1024 * 1024);
		let enviados = 0;
		const flujo = new ReadableStream<Uint8Array>({
			pull(c) {
				enviados++;
				if (enviados > 10) c.close();
				else c.enqueue(trozo);
			}
		});
		const t2 = listas('2026-12-12T00:00:00Z');
		expect(
			await porCanal({
				nodo: NODO,
				info: info(t2),
				claves: [panel.publica],
				pedir: async () => new Response(flujo)
			})
		).toEqual({ resultado: 'rechazada', motivo: 'the list is too large' });
		expect(enviados).toBeLessThan(10);
		expect(consolaEn(NUEVA_IP)).toBeNull();
	});

	it('sin conexión o con el panel fallando: se queda con la que tiene y lo reintenta', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		const o = { nodo: NODO, info: info(t), claves: [panel.publica] };
		expect(
			await porCanal({
				...o,
				pedir: async () => {
					throw new TypeError('fetch failed');
				}
			})
		).toEqual({ resultado: 'sin-conexion' });
		expect(await porCanal({ ...o, pedir: responder('', { status: 503 }) })).toEqual({
			resultado: 'sin-conexion'
		});
		expect(consolaEn('1.13.183.49')).not.toBeNull();
		/* Un fallo de red no cuenta como intento: en el latido siguiente se vuelve a pedir. */
		expect(await porCanal({ ...o, pedir: responder(porPanel(t)) })).toEqual({
			resultado: 'adoptada'
		});
	});

	it('un panel que no reparte listas no borra la que hay', async () => {
		expect(
			await porCanal({ nodo: NODO, info: null, claves: [panel.publica], pedir: responder('') })
		).toEqual({ resultado: 'no-toca' });
		expect(fuenteListas()?.origen).toBe('imagen');
	});

	it('cada nodo espera su escalón tras un cambio: no bajan todos a la vez', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		const emitida = '2026-12-11T10:00:00Z';
		const desde = Date.parse(emitida);
		const nodos = Array.from({ length: 200 }, (_, i) => `nodo-${i}`);
		const retardos = nodos.map(retardoDe);
		expect(Math.min(...retardos)).toBeGreaterThanOrEqual(0);
		expect(Math.max(...retardos)).toBeLessThan(ESCALON_MS);
		/* Repartidos: en la primera media hora no cae ni la mitad. */
		expect(retardos.filter((r) => r < 30 * 60_000).length).toBeLessThan(100);
		const n = nodos[retardos.indexOf(Math.max(...retardos))];
		const o = {
			nodo: n,
			info: info(t, emitida),
			claves: [panel.publica],
			pedir: responder(porPanel(t))
		};
		expect(await porCanal({ ...o, ahora: desde + 60_000 })).toEqual({ resultado: 'esperando' });
		expect(await porCanal({ ...o, ahora: desde + ESCALON_MS })).toEqual({ resultado: 'adoptada' });
	});
});

describe('por el registro de Community', () => {
	const publicacion = generarClaves();
	const registro = generarClaves();
	const confianza = leerConfianza(undefined, publicacion.publica);
	const cert = (msp = MSP_REGISTRO) =>
		firmarDelegacion(publicacion.privada, {
			tipo: 'delegacion-licencias',
			version: 1,
			msp,
			clavePublica: registro.publica,
			modulos: ['dionaea'],
			emitida: '2026-01-01T00:00:00Z',
			caduca: '2099-01-01T00:00:00Z'
		});
	const porRegistroFirmada = (texto: string, msp?: string) =>
		JSON.stringify({ lista: texto, firma: firmar(registro.privada, texto), delegacion: cert(msp) });

	it('se baja con el certificado del registro, y luego pregunta con su huella y recibe 304', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		const vistas: (string | null)[] = [];
		const pedir = async (h: string | null) => {
			vistas.push(h);
			return h === huellaListasAgentes(t)
				? new Response(null, { status: 304 })
				: new Response(porRegistroFirmada(t));
		};
		expect(await porRegistro({ publicacion: confianza, pedir })).toEqual({ resultado: 'adoptada' });
		expect(fuenteListas()?.origen).toBe('registro');
		expect(await porRegistro({ publicacion: confianza, pedir })).toEqual({
			resultado: 'sin-cambios'
		});
		expect(vistas).toEqual([null, huellaListasAgentes(t)]);
	});

	it('el certificado de un MSP o una firma suelta del panel no valen para un Community', async () => {
		const t = listas('2026-12-11T00:00:00Z');
		expect(
			await porRegistro({
				publicacion: confianza,
				pedir: async () => new Response(porRegistroFirmada(t, 'un-msp'))
			})
		).toMatchObject({ resultado: 'rechazada' });
		expect(
			await porRegistro({ publicacion: confianza, pedir: async () => new Response(porPanel(t)) })
		).toMatchObject({ resultado: 'rechazada' });
		expect(consolaEn(NUEVA_IP)).toBeNull();
	});

	it('sin registro, sin claves o sin red: nada cambia', async () => {
		expect(await porRegistro({ publicacion: confianza, pedir: async () => null })).toEqual({
			resultado: 'no-toca'
		});
		expect(await porRegistro({ publicacion: null, pedir: async () => null })).toEqual({
			resultado: 'no-toca'
		});
		expect(
			await porRegistro({
				publicacion: confianza,
				pedir: async () => {
					throw new TypeError('fetch failed');
				}
			})
		).toEqual({ resultado: 'sin-conexion' });
		expect(fuenteListas()?.origen).toBe('imagen');
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El registro gratuito en un nodo Community, con firmas de verdad: qué desbloquea
 * una licencia de registro, qué no desbloquea nada, y que Cloud sigue igual. Las
 * dos claves son de usar y tirar. La base y el panel se simulan: el recorrido
 * completo contra Postgres está en herramientas/e2e/registro.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { cumpleReto } from '@sugardaddy/canal/reto-correo';
import {
	MODULOS_GRATIS,
	MODULOS_REGISTRO,
	codificarCodigo,
	firmarDelegacion,
	firmarLicencia,
	firmarLicenciaDelegada,
	generarClaves,
	VERSION_TEXTOS_REGISTRO,
	type Delegacion,
	type Licencia,
	type LicenciaFirmada
} from '@sugardaddy/canal';

const { env } = vi.hoisted(() => ({ env: {} as Record<string, string | undefined> }));
vi.mock('#lib/server/entorno.ts', () => ({ env }));

/* Los ajustes como un mapa: lo único de la base que usa esto. */
const bd = vi.hoisted(() => ({ ajustes: new Map<string, unknown>(), auditoria: [] as unknown[] }));
vi.mock('./db', () => {
	const clave = { nombre: 'clave' };
	return {
		schema: { ajustes: { clave }, auditoria: { tabla: 'auditoria' } },
		db: {
			select: () => ({
				from: () => ({
					where: async (c: { clave: string }) =>
						bd.ajustes.has(c.clave) ? [{ valor: bd.ajustes.get(c.clave) }] : []
				})
			}),
			insert: (t: { tabla?: string }) => ({
				values: (v: { clave: string; valor: unknown }) => {
					if (t.tabla === 'auditoria') {
						bd.auditoria.push(v);
						return Promise.resolve();
					}
					return {
						onConflictDoUpdate: async () => {
							bd.ajustes.set(v.clave, v.valor);
						}
					};
				}
			}),
			delete: () => ({
				where: async (c: { clave: string }) => {
					bd.ajustes.delete(c.clave);
				}
			})
		}
	};
});
vi.mock('drizzle-orm', async (original) => ({
	...(await original<typeof import('drizzle-orm')>()),
	eq: (_: unknown, clave: string) => ({ clave })
}));
vi.mock('./canal', () => ({
	urlPanelValida: () => true,
	gestionadoPorPanel: vi.fn(async () => false)
}));
vi.mock('./consultas', () => ({
	auditar: vi.fn(async () => {}),
	cabecera: async () => ({ cliente: { nombre: 'Prueba', nodo: 'n1', version: '1.0.0' } }),
	guardarAutoActualizar: vi.fn(async (_: string, v: unknown) => {
		bd.ajustes.set('auto-actualizar', v);
	}),
	autoActualizar: async () =>
		(bd.ajustes.get('auto-actualizar') as { activo: boolean } | undefined) ?? {
			decidido: false,
			activo: true,
			correo: null,
			consentimiento: null
		}
}));

const { autorizados, porQueNo } = await import('./catalogo');
const { coberturaLicencia, modulosDeRegistro } = await import('./candado');
const {
	activar,
	activarGratis,
	avisarContacto,
	canjear,
	estadoRegistro,
	indicadoresPorRegistro,
	pedirRegistro,
	renovar,
	webRegistro
} = await import('./registro');
const canal = await import('./canal');

const AHORA = Date.parse('2026-11-05T10:00:00Z');
const dias = (n: number) => new Date(AHORA + n * 86_400_000).toISOString();
const kino = generarClaves();
const panel = generarClaves();
const otro = generarClaves();

const certificado = (caduca = dias(500), modulos = [...MODULOS_REGISTRO], msp = 'registro') => {
	const d: Delegacion = {
		tipo: 'delegacion-licencias',
		version: 1,
		msp,
		clavePublica: panel.publica,
		modulos,
		emitida: dias(-10),
		caduca
	};
	return firmarDelegacion(kino.privada, d);
};
const licencia = (l: Partial<Licencia> = {}): Licencia => ({
	tipo: 'licencia',
	version: 1,
	cliente: 'community-registro',
	nodo: 'community',
	nodoClave: 'AA==',
	modulos: [...MODULOS_REGISTRO],
	marca: 'r-prueba',
	emitida: dias(-1),
	caduca: dias(364),
	...l
});
const firmada = (l: Partial<Licencia> = {}, d = certificado()): LicenciaFirmada =>
	firmarLicenciaDelegada(panel.privada, licencia(l), d);
const TOKEN = 'a'.repeat(43);
const codigo = (f: LicenciaFirmada = firmada()) =>
	codificarCodigo({ licencia: f, token: TOKEN, correo: 'ana@ejemplo.es' });

beforeEach(() => {
	bd.ajustes.clear();
	bd.auditoria.length = 0;
	env.EDICION = 'community';
	env.PUBLICACION_CLAVE_PUBLICA = kino.publica;
	env.CLAVE_SECRETOS = 'ab'.repeat(32);
	vi.mocked(canal.gestionadoPorPanel).mockResolvedValue(false);
	vi.unstubAllGlobals();
});

describe('sin registro no se desbloquea nada', () => {
	it('solo las gratis; las de registro dicen que se activan con el registro', async () => {
		expect(new Set(await autorizados())).toEqual(new Set(MODULOS_GRATIS));
		const cubre = await coberturaLicencia();
		expect(cubre('cowrie')).toBe('cubierta');
		expect(cubre('smb')).toBe('registro.sin');
		expect(cubre('mysql')).toBe('licencia.sin');
		expect(porQueNo({ id: 'smb', incluida: false, licencia: cubre('smb') })).toBe(
			'Free with one click'
		);
		expect(porQueNo({ id: 'mysql', incluida: false, licencia: cubre('mysql') })).toBe(
			'Included in Sugardaddy Cloud'
		);
	});

	it('sin clave de publicación: ni autoriza ni cubre, aunque haya licencia', async () => {
		delete env.PUBLICACION_CLAVE_PUBLICA;
		bd.ajustes.set('licencia', firmada());
		expect(await modulosDeRegistro()).toEqual([]);
		expect(new Set(await autorizados())).toEqual(new Set(MODULOS_GRATIS));
		const cubre = await coberturaLicencia();
		expect(cubre('smb')).toBe('registro.sin');
		expect(cubre('cowrie')).toBe('cubierta');
		const r = await activar('a@b.c', codigo(), AHORA);
		expect(r.ok).toBe(false);
		expect(bd.ajustes.has('registro')).toBe(false);
	});

	it.each([
		['otra clave de panel', () => firmarLicenciaDelegada(otro.privada, licencia(), certificado())],
		['sin certificado', () => firmarLicencia(panel.privada, licencia())],
		['firmada directamente con otra clave', () => firmarLicencia(otro.privada, licencia())],
		[
			'un certificado que no es de registro',
			() => firmada({}, certificado(dias(500), [...MODULOS_REGISTRO], 'msp-acme'))
		],
		[
			'un módulo de Cloud colado',
			() => firmada({ modulos: ['smb', 'mysql'] }, certificado(dias(500), ['smb', 'mysql']))
		],
		['caducada', () => firmada({ caduca: dias(-1), emitida: dias(-30) })],
		['certificado caducado', () => firmada({}, certificado(dias(-1)))]
	])('un código con %s se rechaza y no guarda nada', async (_, f) => {
		const r = await activar('a@b.c', codigo(f()), AHORA);
		expect(r.ok).toBe(false);
		expect(bd.ajustes.has('licencia')).toBe(false);
		expect(bd.ajustes.has('registro')).toBe(false);
		expect(bd.ajustes.has('auto-actualizar')).toBe(false);
	});

	it('una licencia manipulada no vale ni pegada ni guardada', async () => {
		const f = firmada({ modulos: ['smb'] });
		const tocada = { ...f, licencia: f.licencia.replace('"smb"', '"smb","rdp"') };
		expect((await activar('a@b.c', codigo(tocada), AHORA)).ok).toBe(false);
		bd.ajustes.set('licencia', tocada);
		expect(await modulosDeRegistro()).toEqual([]);
	});

	it('un texto que no es un código', async () => {
		expect((await activar('a@b.c', 'hola', AHORA)).ok).toBe(false);
		expect((await activar('a@b.c', 'SDR1.%%%', AHORA)).ok).toBe(false);
		expect((await activar('a@b.c', `SDR1.${'A'.repeat(20000)}`, AHORA)).ok).toBe(false);
	});
});

describe('con el código de activación', () => {
	it('desbloquea exactamente lo de registro y deja las actualizaciones encendidas', async () => {
		const r = await activar('admin@n.es', codigo(), AHORA);
		expect(r.ok).toBe(true);
		expect(new Set(await modulosDeRegistro())).toEqual(new Set(MODULOS_REGISTRO));
		const lista = new Set(await autorizados());
		for (const m of MODULOS_REGISTRO) expect(lista.has(m)).toBe(true);
		expect(lista.has('mysql')).toBe(false);
		const cubre = await coberturaLicencia();
		expect(cubre('smb')).toBe('cubierta');
		expect(cubre('mysql')).toBe('licencia.sin');
		expect(bd.ajustes.get('auto-actualizar')).toMatchObject({
			activo: true,
			correo: 'ana@ejemplo.es'
		});
		/* El token no se guarda en claro. */
		expect(JSON.stringify(bd.ajustes.get('registro'))).not.toContain(TOKEN);
		expect((await estadoRegistro(AHORA)).estado).toBe('vigente');
	});

	it('registrarse no toca la actualización automática: quien la apagó la sigue teniendo apagada (D4)', async () => {
		bd.ajustes.set('auto-actualizar', {
			decidido: false,
			activo: false,
			correo: null,
			consentimiento: null
		});
		expect((await activar('admin@n.es', codigo(), AHORA)).ok).toBe(true);
		expect(bd.ajustes.get('auto-actualizar')).toMatchObject({
			decidido: true,
			activo: false,
			correo: 'ana@ejemplo.es'
		});
	});

	it('un nodo gestionado por un panel no se registra', async () => {
		vi.mocked(canal.gestionadoPorPanel).mockResolvedValue(true);
		expect((await activar('a@b.c', codigo(), AHORA)).ok).toBe(false);
		expect(bd.ajustes.has('licencia')).toBe(false);
	});

	it('un nodo de Cloud no se registra', async () => {
		delete env.EDICION;
		expect((await activar('a@b.c', codigo(), AHORA)).ok).toBe(false);
	});

	it('caducada: sigue autorizada para decir que ha caducado, pero no cubre', async () => {
		const f = firmada({ emitida: dias(-30), caduca: dias(-1) });
		bd.ajustes.set('licencia', f);
		bd.ajustes.set('registro', {
			correo: 'a@b.c',
			token: 'x',
			activado: dias(-30),
			renovada: null,
			fallo: null
		});
		expect(new Set(await modulosDeRegistro())).toEqual(new Set(MODULOS_REGISTRO));
		const cubre = await coberturaLicencia();
		expect(cubre('smb')).toBe('registro.caducado');
		expect(cubre('cowrie')).toBe('cubierta');
		expect((await estadoRegistro()).estado).toBe('caducada');
	});
});

describe('renovación', () => {
	const respuesta = (status: number, cuerpo: unknown = {}) =>
		vi.fn(async () => new Response(JSON.stringify(cuerpo), { status }));

	it('no llama al panel si no le toca', async () => {
		await activar('a@b.c', codigo(), AHORA);
		const f = respuesta(200, {});
		vi.stubGlobal('fetch', f);
		expect(await renovar(AHORA)).toBe('no-toca');
		expect(f).not.toHaveBeenCalled();
	});

	it('en el último tercio manda SOLO el token y guarda la licencia nueva', async () => {
		await activar('a@b.c', codigo(), AHORA);
		const tarde = AHORA + 300 * 86_400_000;
		const nueva = firmada({ emitida: dias(299), caduca: dias(650) });
		const f = respuesta(200, { licencia: nueva });
		vi.stubGlobal('fetch', f);
		expect(await renovar(tarde)).toBe('renovada');
		const [, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(JSON.parse(init.body as string)).toEqual({ token: TOKEN });
		expect(bd.ajustes.get('licencia')).toEqual(nueva);
	});

	it.each([
		[
			'otra clave',
			() => firmarLicenciaDelegada(otro.privada, licencia({ caduca: dias(650) }), certificado())
		],
		[
			'un módulo de más',
			() => firmada({ modulos: ['mysql'], caduca: dias(650) }, certificado(dias(900), ['mysql']))
		],
		['nada', () => null]
	])('lo que devuelva el panel se verifica: %s no sustituye a la licencia', async (_, l) => {
		await activar('a@b.c', codigo(), AHORA);
		const antes = bd.ajustes.get('licencia');
		vi.stubGlobal('fetch', respuesta(200, { licencia: l() }));
		expect(await renovar(AHORA + 300 * 86_400_000)).toBe('invalida');
		expect(bd.ajustes.get('licencia')).toEqual(antes);
	});

	it('falla cerrado sin lanzar: panel caído, sin registro disponible o registro retirado', async () => {
		await activar('a@b.c', codigo(), AHORA);
		const antes = bd.ajustes.get('licencia');
		const tarde = AHORA + 300 * 86_400_000;
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => {
				throw new Error('sin red');
			})
		);
		expect(await renovar(tarde)).toBe('sin-conexion');
		vi.stubGlobal('fetch', respuesta(503));
		expect(await renovar(tarde)).toBe('no-disponible');
		vi.stubGlobal('fetch', respuesta(429));
		expect(await renovar(tarde)).toBe('no-toca');
		vi.stubGlobal('fetch', respuesta(404));
		expect(await renovar(tarde)).toBe('retirado');
		expect(bd.ajustes.get('licencia')).toEqual(antes);
		expect((await estadoRegistro(tarde)).fallo).toMatch(/withdrawn/);
	});
});

describe('contacto con el panel', () => {
	const respuesta = (status: number) => vi.fn(async () => new Response(null, { status }));

	it('registrado y con actualización automática: manda SOLO el token y la versión', async () => {
		await activar('a@b.c', codigo(), AHORA);
		const f = respuesta(204);
		vi.stubGlobal('fetch', f);
		expect(await avisarContacto()).toBe('avisado');
		const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toMatch(/\/api\/registro\/contacto$/);
		expect(JSON.parse(init.body as string)).toEqual({ token: TOKEN, version: '1.0.0' });
	});

	it('quien apaga la actualización automática deja de contarlo', async () => {
		await activar('a@b.c', codigo(), AHORA);
		bd.ajustes.set('auto-actualizar', { activo: false });
		const f = respuesta(204);
		vi.stubGlobal('fetch', f);
		expect(await avisarContacto()).toBe('no-toca');
		expect(f).not.toHaveBeenCalled();
	});

	it('sin registro no llama; con panel tampoco; sin red no rompe nada', async () => {
		const f = respuesta(204);
		vi.stubGlobal('fetch', f);
		expect(await avisarContacto()).toBe('no-toca');
		await activar('a@b.c', codigo(), AHORA);
		vi.mocked(canal.gestionadoPorPanel).mockResolvedValueOnce(true);
		expect(await avisarContacto()).toBe('no-toca');
		expect(f).not.toHaveBeenCalled();
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => {
				throw new Error('sin red');
			})
		);
		expect(await avisarContacto()).toBe('sin-conexion');
		vi.stubGlobal('fetch', respuesta(404));
		expect(await avisarContacto()).toBe('sin-conexion');
	});
});

describe('agentes de IA compartidos', () => {
	const ind = {
		valor: '45.155.205.1',
		clase: 'ip' as const,
		tipo: 'contenedor' as const,
		primeraVez: dias(0),
		eventos: 1,
		agentes: ['ARTEX']
	};

	it('manda SOLO el token y la lista; 429 dice cuánto esperar; sin registro no llama', async () => {
		const f = vi.fn(async () => Response.json({ aceptados: 1 }));
		vi.stubGlobal('fetch', f);
		expect(await indicadoresPorRegistro([ind])).toBeNull();
		expect(f).not.toHaveBeenCalled();
		await activar('a@b.c', codigo(), AHORA);
		expect(await indicadoresPorRegistro([ind])).toEqual({ ok: true, aceptados: 1 });
		const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toMatch(/\/api\/registro\/indicadores$/);
		expect(JSON.parse(init.body as string)).toEqual({ token: TOKEN, indicadores: [ind] });
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => new Response(null, { status: 429, headers: { 'retry-after': '120' } }))
		);
		expect(await indicadoresPorRegistro([ind])).toEqual({ ok: false, reintentar: 120 });
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => {
				throw new Error('sin red');
			})
		);
		expect(await indicadoresPorRegistro([ind])).toEqual({ ok: false, reintentar: null });
	});
});

describe('Cloud no cambia', () => {
	beforeEach(() => {
		delete env.EDICION;
	});

	it('una licencia de Cloud que incluye las de registro las cubre, y dice Cloud si no', async () => {
		bd.ajustes.set(
			'licencia',
			firmarLicencia(
				kino.privada,
				licencia({
					cliente: 'acme',
					nodo: 'acme-1',
					marca: 'acme-7',
					modulos: ['mysql', ...MODULOS_REGISTRO],
					caduca: new Date(Date.now() + 86_400_000).toISOString(),
					emitida: new Date(Date.now() - 86_400_000).toISOString()
				})
			)
		);
		const cubre = await coberturaLicencia();
		for (const m of [...MODULOS_REGISTRO, 'mysql']) expect(cubre(m)).toBe('cubierta');
		expect(cubre('postgresql')).toBe('licencia.sin');
	});

	it('sin licencia, lo de registro dice que se espera la licencia (ni «registro» ni «no incluida»)', async () => {
		const cubre = await coberturaLicencia();
		expect(cubre('smb')).toBe('licencia.espera');
		expect(porQueNo({ id: 'smb', incluida: true, licencia: 'licencia.espera' })).toBe(
			'Waiting for your Cloud license'
		);
		/* Con una licencia que no lo incluye, sí es «no está en ella». */
		expect(porQueNo({ id: 'smb', incluida: true, licencia: 'licencia.sin' })).toBe(
			'Not in your Cloud license'
		);
	});

	it('sin clave para cotejar, sigue juzgándolo la trampa', async () => {
		delete env.PUBLICACION_CLAVE_PUBLICA;
		const cubre = await coberturaLicencia();
		expect(cubre('smb')).toBe('cubierta');
	});

	it('el registro no autoriza nada en un nodo de Cloud', async () => {
		bd.ajustes.set('licencia', firmada());
		expect(await autorizados()).toEqual([]);
	});
});

describe('el código del correo, sin enlace', () => {
	const respuesta = (status: number, cuerpo: unknown = {}) =>
		vi.fn(async () => new Response(JSON.stringify(cuerpo), { status }));
	const pedir = async () => {
		const f = respuesta(202, { resultado: 'enviado' });
		vi.stubGlobal('fetch', f);
		expect(await pedirRegistro('ana@ejemplo.es', AHORA)).toBe('enviado');
		return f;
	};

	it('pide el código corto y lo deja pendiente para ese correo', async () => {
		const f = await pedir();
		/* La primera llamada es la del reto (un panel sin él contesta otra cosa y se sigue). */
		expect(String((f.mock.calls[0] as unknown as [string])[0])).toMatch(
			/\/api\/registro\/reto\?para=alta$/
		);
		const [url, init] = f.mock.calls[1] as unknown as [string, RequestInit];
		expect(url).toMatch(/\/api\/registro$/);
		expect(JSON.parse(init.body as string)).toMatchObject({
			correo: 'ana@ejemplo.es',
			origen: 'consola',
			entrega: 'codigo'
		});
		expect((await estadoRegistro(AHORA)).pendiente).toBe('ana@ejemplo.es');
		/* Pasado un día, el código del correo ya no vale y no se ofrece. */
		expect((await estadoRegistro(AHORA + 25 * 3600_000)).pendiente).toBeNull();
	});

	it('resuelve el reto del panel y lo manda con la petición (C50/V17)', async () => {
		const reto = `r1.${Buffer.from(
			JSON.stringify({ p: 'alta', i: 'AAAAAAAAAAAAAAAAAAAAAA', c: 9e12, b: 8 })
		).toString('base64url')}.firma`;
		const f = vi.fn(async (url: string) =>
			String(url).includes('/reto?')
				? new Response(JSON.stringify({ reto, bits: 8 }), { status: 200 })
				: new Response(JSON.stringify({ resultado: 'enviado' }), { status: 202 })
		);
		vi.stubGlobal('fetch', f);
		expect(await pedirRegistro('ana@ejemplo.es', AHORA)).toBe('enviado');
		const cuerpo = JSON.parse(
			(f.mock.calls[1] as unknown as [string, RequestInit])[1].body as string
		);
		expect(cuerpo.reto).toBe(reto);
		expect(cumpleReto(reto, cuerpo.nonce, 8)).toBe(true);
		/* Sin reto bueno el panel contesta 428: para la persona, no disponible. */
		vi.stubGlobal('fetch', respuesta(428, { resultado: 'reto' }));
		expect(await pedirRegistro('ana@ejemplo.es', AHORA)).toBe('no-disponible');
	});

	it('canjea el código, activa como si se pegara y borra lo pendiente', async () => {
		await pedir();
		const f = respuesta(200, { resultado: 'activado', codigo: codigo() });
		vi.stubGlobal('fetch', f);
		const r = await canjear(
			'admin@n.es',
			{ codigo: 'abcde-fghjk', condiciones: true, novedades: true },
			AHORA
		);
		expect(r.ok).toBe(true);
		const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toMatch(/\/api\/registro\/canjear$/);
		expect(JSON.parse(init.body as string)).toEqual({
			correo: 'ana@ejemplo.es',
			codigo: 'abcde-fghjk',
			condiciones: true,
			novedades: true,
			/* La versión de los textos enseñados: el panel la guarda con la aceptación. */
			textos: VERSION_TEXTOS_REGISTRO
		});
		const e = await estadoRegistro(AHORA);
		expect(e.estado).toBe('vigente');
		expect(e.pendiente).toBeNull();
	});

	it('enlaza las condiciones y la privacidad de la web del panel', () => {
		const w = webRegistro();
		expect(w?.condiciones).toMatch(/^https:\/\/[^/]+\/registration-terms$/);
		expect(w?.privacidad).toMatch(/^https:\/\/[^/]+\/privacy$/);
	});

	it('sin aceptar las condiciones no manda nada', async () => {
		await pedir();
		const f = respuesta(200, {});
		vi.stubGlobal('fetch', f);
		const r = await canjear('a@b.c', { codigo: 'X', condiciones: false, novedades: false }, AHORA);
		expect(r.ok).toBe(false);
		expect(f).not.toHaveBeenCalled();
	});

	it('lo que devuelva el panel se verifica igual: una licencia falsa no activa', async () => {
		await pedir();
		const falsa = firmarLicenciaDelegada(otro.privada, licencia(), certificado());
		vi.stubGlobal(
			'fetch',
			respuesta(200, {
				codigo: codificarCodigo({ licencia: falsa, token: TOKEN, correo: 'ana@ejemplo.es' })
			})
		);
		const r = await canjear('a@b.c', { codigo: 'X', condiciones: true, novedades: false }, AHORA);
		expect(r.ok).toBe(false);
		expect((await estadoRegistro(AHORA)).estado).toBe('sin');
		expect((await estadoRegistro(AHORA)).pendiente).toBe('ana@ejemplo.es');
	});

	it('un código mal escrito, sin pedido o sin red lo dice sin lanzar', async () => {
		vi.stubGlobal('fetch', respuesta(410, { resultado: 'codigo' }));
		const sin = await canjear('a@b.c', { codigo: 'X', condiciones: true, novedades: false }, AHORA);
		expect(sin.ok).toBe(false);
		await pedir();
		vi.stubGlobal('fetch', respuesta(410, { resultado: 'codigo' }));
		const mal = await canjear('a@b.c', { codigo: 'X', condiciones: true, novedades: false }, AHORA);
		expect(mal).toMatchObject({ ok: false, error: expect.stringMatching(/not valid/) });
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => Promise.reject(new Error('sin red')))
		);
		const red = await canjear('a@b.c', { codigo: 'X', condiciones: true, novedades: false }, AHORA);
		expect(red).toMatchObject({ ok: false, error: expect.stringMatching(/Could not reach/) });
	});
});

describe('sin correo (Kino, 2026-11-25)', () => {
	const respuesta = (status: number, cuerpo: unknown = {}) =>
		vi.fn(async () => new Response(JSON.stringify(cuerpo), { status }));
	const anonimo = (f: LicenciaFirmada = firmada()) =>
		codificarCodigo({ licencia: f, token: TOKEN, correo: null });

	it('un clic con las condiciones: pide la licencia sin correo ni nombre y la activa', async () => {
		const f = respuesta(200, { resultado: 'activado', codigo: anonimo() });
		vi.stubGlobal('fetch', f);
		const r = await activarGratis('admin@n.es', { condiciones: true }, AHORA);
		expect(r).toMatchObject({ ok: true });
		const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(url).toMatch(/\/api\/registro\/anonimo$/);
		/* Solo esto: ni correo, ni el nombre de la empresa, ni token si no había registro. */
		expect(JSON.parse(init.body as string)).toEqual({
			condiciones: true,
			textos: VERSION_TEXTOS_REGISTRO,
			nodo: 'n1',
			version: '1.0.0'
		});
		const e = await estadoRegistro(AHORA);
		expect(e).toMatchObject({ estado: 'vigente', correo: null });
		expect(new Set(await modulosDeRegistro())).toEqual(new Set(MODULOS_REGISTRO));
		/* Las actualizaciones automáticas siguen encendidas (lo son de serie), también sin correo. */
		expect(bd.ajustes.get('auto-actualizar')).toMatchObject({ activo: true, correo: null });
		expect(JSON.stringify(bd.ajustes.get('registro'))).not.toContain(TOKEN);
	});

	it('sin aceptar las condiciones, sin clave o en Cloud no manda nada', async () => {
		const f = respuesta(200, { codigo: anonimo() });
		vi.stubGlobal('fetch', f);
		expect((await activarGratis('a@b.c', { condiciones: false }, AHORA)).ok).toBe(false);
		delete env.PUBLICACION_CLAVE_PUBLICA;
		expect((await activarGratis('a@b.c', { condiciones: true }, AHORA)).ok).toBe(false);
		env.PUBLICACION_CLAVE_PUBLICA = kino.publica;
		env.EDICION = 'cloud';
		expect((await activarGratis('a@b.c', { condiciones: true }, AHORA)).ok).toBe(false);
		expect(f).not.toHaveBeenCalled();
	});

	it('lo que devuelva el panel se verifica: una licencia falsa no activa; 429 y sin red lo dicen', async () => {
		const falsa = firmarLicenciaDelegada(otro.privada, licencia(), certificado());
		vi.stubGlobal('fetch', respuesta(200, { codigo: anonimo(falsa) }));
		expect((await activarGratis('a@b.c', { condiciones: true }, AHORA)).ok).toBe(false);
		expect((await estadoRegistro(AHORA)).estado).toBe('sin');
		vi.stubGlobal('fetch', respuesta(429, { resultado: 'limite' }));
		expect(await activarGratis('a@b.c', { condiciones: true }, AHORA)).toMatchObject({
			ok: false,
			error: expect.stringMatching(/Too many/)
		});
		vi.stubGlobal('fetch', respuesta(503, { resultado: 'no-disponible' }));
		expect(await activarGratis('a@b.c', { condiciones: true }, AHORA)).toMatchObject({
			ok: false,
			error: expect.stringMatching(/not available/)
		});
		vi.stubGlobal(
			'fetch',
			vi.fn(async () => Promise.reject(new Error('sin red')))
		);
		expect(await activarGratis('a@b.c', { condiciones: true }, AHORA)).toMatchObject({
			ok: false,
			error: expect.stringMatching(/Could not reach/)
		});
	});

	it('el correo, después: el canje manda el token del registro y respeta la actualización elegida', async () => {
		vi.stubGlobal('fetch', respuesta(200, { codigo: anonimo() }));
		expect((await activarGratis('admin@n.es', { condiciones: true }, AHORA)).ok).toBe(true);
		/* La persona apaga la actualización automática; dar el correo no la vuelve a encender. */
		bd.ajustes.set('auto-actualizar', {
			decidido: true,
			activo: false,
			correo: null,
			consentimiento: null
		});
		vi.stubGlobal('fetch', respuesta(202, { resultado: 'enviado' }));
		expect(await pedirRegistro('ana@ejemplo.es', AHORA)).toBe('enviado');
		const f = respuesta(200, { resultado: 'activado', codigo: codigo() });
		vi.stubGlobal('fetch', f);
		const r = await canjear(
			'admin@n.es',
			{ codigo: 'abcde-fghjk', condiciones: true, novedades: true },
			AHORA
		);
		expect(r.ok).toBe(true);
		const [, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(JSON.parse(init.body as string)).toMatchObject({
			correo: 'ana@ejemplo.es',
			token: TOKEN
		});
		expect((await estadoRegistro(AHORA)).correo).toBe('ana@ejemplo.es');
		expect(bd.ajustes.get('auto-actualizar')).toMatchObject({
			activo: false,
			correo: 'ana@ejemplo.es'
		});
	});

	it('reactivar con un registro ya hecho manda su token: el panel da el mismo registro', async () => {
		vi.stubGlobal('fetch', respuesta(200, { codigo: anonimo() }));
		expect((await activarGratis('admin@n.es', { condiciones: true }, AHORA)).ok).toBe(true);
		const f = respuesta(200, { codigo: anonimo() });
		vi.stubGlobal('fetch', f);
		expect((await activarGratis('admin@n.es', { condiciones: true }, AHORA)).ok).toBe(true);
		const [, init] = f.mock.calls[0] as unknown as [string, RequestInit];
		expect(JSON.parse(init.body as string).token).toBe(TOKEN);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
import { error, fail, redirect } from '@sveltejs/kit';
import { entreComillas } from '#lib/formato.ts';
import { SIN_IDENTIFICADOR, identificador } from '#lib/identificador.ts';
import { exigir } from '#lib/server/auth/permisos.ts';
import { permisoDeAlcance } from '#lib/permisos.ts';
import {
	darDeBajaDestino,
	edicionDestino,
	editarDestino,
	fichaDestino,
	leerFormulario,
	valoresDeFormulario
} from '#lib/server/destinos.ts';
import { DestinoNoDisponible, regenerarToken } from '#lib/server/gestion.ts';
import { ErrorCliente, altaSensorRemoto, consolaParaAlta } from '#lib/server/sensores-remotos.ts';
import { nombreConsola } from '#lib/server/direccion-consola.ts';
import { alcanceDeFicha, fijarAlcance, leerAlcance } from '#lib/server/alcance-ficha.ts';
import {
	abrirPuertos,
	cortafuegosDeFicha,
	guardarCortafuegos,
	guardarCredencialNube,
	probarCredencialNube,
	quitarCredencialNube
} from '#lib/server/cortafuegos-ficha.ts';
import {
	conexionDeDestino,
	conexionIntuneDeDestino,
	conexionSentinelDeDestino,
	guardarConexion,
	guardarConexionIntune,
	guardarConexionSentinel,
	probarConexion,
	probarConexionIntune,
	probarConexionSentinel,
	quitarConexion,
	quitarConexionIntune,
	quitarConexionSentinel
} from '#lib/server/conector-ficheros.ts';

export const load = async ({ params, url }) => {
	const destino = await fichaDestino(params.id);
	if (!destino) error(404, 'That target does not exist.');
	return {
		ahora: Date.now(),
		creado: url.searchParams.has('creado'),
		destino,
		/* Para «Instalar un sensor aquí», si esa máquina no resuelve el nombre de la consola. */
		consola: consolaParaAlta(url.hostname),
		/* Por qué salidas avisa lo de este sensor (lib/alcance.ts); sin sensor, no hay qué decir. */
		alcance: destino.sensor ? await alcanceDeFicha('sensor', destino.sensor.id) : null,
		/* El cortafuegos de su nube, si esta edición sabe abrirlo (cortafuegos-ficha.ts). */
		cortafuegos: destino.sensor ? await cortafuegosDeFicha(destino.sensor.id) : null,
		/* La conexión de Microsoft 365 de un tenant (D3), si esta edición la tiene. */
		m365: await conexionDeDestino(params.id),
		/* La de Intune (intune@1, docs/diseno/intune.md), aparte de la de Microsoft 365. */
		intune: await conexionIntuneDeDestino(params.id),
		/* La de lectura de Sentinel (simulación de adversarios, Cloud con licencia simulacion). */
		sentinel: await conexionSentinelDeDestino(params.id)
	};
};

export const actions = {
	/* Lo que dice el sensor de este destino de una salida: enviar, no enviar o heredar. */
	alcance: async ({ params, request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const v = leerAlcance(await request.formData());
		exigir(locals, permisoDeAlcance(v?.envia));
		const destino = await fichaDestino(params.id);
		if (!destino) error(404, 'That target does not exist.');
		if (!v || !destino.sensor)
			return fail(400, {
				accion: 'alcance' as const,
				errores: ['That output or value is not valid.']
			});
		if (!(await fijarAlcance(u.correo, { ...v, nivel: 'sensor', objeto: destino.sensor.id })))
			return fail(400, { accion: 'alcance' as const, errores: ['That output no longer exists.'] });
		return { accion: 'alcance' as const, mensaje: 'Alerts for this sensor saved.' };
	},

	/*
	 * De qué grupo de seguridad de red es la máquina de este sensor. Cambiar el
	 * cortafuegos de una nube es cosa de quien administra la consola.
	 */
	cortafuegos: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const destino = await fichaDestino(params.id);
		if (!destino) error(404, 'That target does not exist.');
		const nsg = String((await request.formData()).get('nsg') ?? '');
		const fallo = (texto: string) =>
			fail(400, { accion: 'cortafuegos' as const, error: texto, nsg });
		if (!destino.sensor) return fallo('This target has no sensor.');
		const mal = await guardarCortafuegos(u.correo, destino.sensor.id, nsg);
		if (mal) return fallo(mal);
		return {
			accion: 'cortafuegos' as const,
			mensaje: nsg.trim() ? 'Network security group saved.' : 'Network security group removed.'
		};
	},

	/*
	 * La credencial de Azure con la que se abren los puertos: una aplicación de Entra
	 * propia, no la del bloqueo (cortafuegos-ficha.ts). Es de la consola, no del sensor:
	 * vale para las fichas de todos. Con «quitar», se borra y ya no se abre nada.
	 */
	credencialNube: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		if (f.get('quitar') === 'si') {
			await quitarCredencialNube(u.correo);
			return {
				accion: 'credencialNube' as const,
				mensaje:
					'Azure credential removed. The honeypot rules it had opened were removed from the security groups (see the audit log).'
			};
		}
		const tenant = String(f.get('tenant') ?? '');
		const aplicacion = String(f.get('aplicacion') ?? '');
		const mal = await guardarCredencialNube(u.correo, {
			tenant,
			aplicacion,
			secreto: String(f.get('secreto') ?? '')
		});
		if (mal)
			return fail(400, { accion: 'credencialNube' as const, error: mal, tenant, aplicacion });
		return { accion: 'credencialNube' as const, mensaje: 'Azure credential saved.' };
	},
	/* «Test connection» de esa credencial: lo escrito, sin guardarlo; solo lee. */
	credencialNubeProbar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const tenant = String(f.get('tenant') ?? '');
		const aplicacion = String(f.get('aplicacion') ?? '');
		const r = await probarCredencialNube(u.correo, {
			tenant,
			aplicacion,
			secreto: String(f.get('secreto') ?? '')
		});
		if ('errores' in r)
			return fail(400, {
				accion: 'credencialNube' as const,
				error: r.errores.join(' '),
				tenant,
				aplicacion
			});
		return { accion: 'credencialNube' as const, prueba: r.prueba, tenant, aplicacion };
	},

	/* La conexión de Microsoft 365 de un tenant (D3): guardarla, probarla o quitarla. */
	m365: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		if (f.get('quitar') === 'si') {
			await quitarConexion(u.correo, params.id);
			return { accion: 'm365' as const, mensaje: 'Microsoft 365 connection removed.' };
		}
		const r = await guardarConexion(u.correo, params.id, f);
		if (!r.ok) return fail(400, { accion: 'm365' as const, error: r.error });
		const p = await probarConexion(u.correo, params.id);
		return p.ok
			? {
					accion: 'm365' as const,
					mensaje: 'Saved and tested: the connection works.',
					avisos: p.avisos
				}
			: fail(400, {
					accion: 'm365' as const,
					error: `Saved, but the test failed: ${p.error}`,
					avisos: p.avisos
				});
	},
	m365Probar: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const carpeta = String((await request.formData()).get('carpeta') ?? '').trim();
		const p = await probarConexion(u.correo, params.id, carpeta || undefined);
		if (!p.ok) return fail(400, { accion: 'm365' as const, error: p.error, avisos: p.avisos });
		return {
			accion: 'm365' as const,
			mensaje: p.carpeta
				? `It works, and the application can reach ${p.carpeta.web}.`
				: 'It works: the application has Sites.Selected.',
			avisos: p.avisos
		};
	},

	/* La conexión de Intune de un tenant (intune@1): guardarla, probarla o quitarla. */
	intune: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		if (f.get('quitar') === 'si') {
			await quitarConexionIntune(u.correo, params.id);
			return { accion: 'intune' as const, mensaje: 'Intune connection removed.' };
		}
		const r = await guardarConexionIntune(u.correo, params.id, f);
		if (!r.ok) return fail(400, { accion: 'intune' as const, error: r.error });
		const p = await probarConexionIntune(u.correo, params.id);
		return p.ok
			? {
					accion: 'intune' as const,
					mensaje: 'Saved and tested: the connection works.',
					avisos: p.avisos
				}
			: fail(400, {
					accion: 'intune' as const,
					error: `Saved, but the test failed: ${p.error}`,
					avisos: p.avisos
				});
	},
	/* La conexión de lectura de Sentinel (docs/diseno/sentinel-lectura.md): guardar y probar, o quitar. */
	sentinel: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		if (f.get('quitar') === 'si') {
			await quitarConexionSentinel(u.correo, params.id);
			return { accion: 'sentinel' as const, mensaje: 'Sentinel connection removed.' };
		}
		const r = await guardarConexionSentinel(u.correo, params.id, f);
		if (!r.ok) return fail(400, { accion: 'sentinel' as const, error: r.error });
		const p = await probarConexionSentinel(u.correo, params.id);
		return p.ok
			? {
					accion: 'sentinel' as const,
					mensaje: 'Saved and tested: the application can read alerts and incidents.',
					avisos: p.avisos
				}
			: fail(400, {
					accion: 'sentinel' as const,
					error: `Saved, but the test failed: ${p.error}`,
					avisos: p.avisos
				});
	},
	intuneProbar: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const grupo = String((await request.formData()).get('grupo') ?? '').trim();
		const p = await probarConexionIntune(u.correo, params.id, grupo || undefined);
		if (!p.ok) return fail(400, { accion: 'intune' as const, error: p.error, avisos: p.avisos });
		return {
			accion: 'intune' as const,
			mensaje: p.grupo
				? `It works, and the group "${p.grupo.nombre}" exists (${p.grupo.id}).`
				: 'It works: the application can manage Intune scripts and read groups.',
			avisos: p.avisos
		};
	},

	/*
	 * Abre en ese grupo los puertos de sus honeypots, o solo dice lo que haría
	 * («Preview»). El resultado vuelve regla a regla.
	 */
	abrir: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const destino = await fichaDestino(params.id);
		if (!destino) error(404, 'That target does not exist.');
		const simular = (await request.formData()).get('simular') === 'si';
		if (!destino.sensor)
			return fail(400, { accion: 'abrir' as const, error: 'This target has no sensor.' });
		const r = await abrirPuertos(u.correo, destino.sensor.id, simular);
		if (!r.ok) return fail(400, { accion: 'abrir' as const, error: r.error });
		return { accion: 'abrir' as const, resultado: r };
	},

	/* El formulario corto, salvo lo que ya dice su sensor (§5.3). */
	editar: async ({ params, request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const e = await edicionDestino(params.id);
		if (!e) error(404, 'That target does not exist.');
		const f = await request.formData();
		const r = leerFormulario(f, e.tipo, e);
		const fallo = (errores: string[]) =>
			fail(400, { accion: 'editar' as const, errores, valores: valoresDeFormulario(f) });
		if (r.errores.length) return fallo(r.errores);
		const x = await editarDestino(u.correo, params.id, {
			nombre: r.nombre,
			descripcion: r.descripcion,
			bloqueados: e.bloqueados
		});
		if (x === 'no-existe') error(404, 'That target does not exist.');
		if (x !== 'editado') {
			const varias = x.dependientes.length > 1;
			return fallo([
				`${varias ? 'The honeypots' : 'The honeypot'} ${entreComillas(x.dependientes)} ${varias ? 'point' : 'points'} to the address of this target: remove ${varias ? 'them' : 'it'} first.`
			]);
		}
		return { accion: 'editar' as const, mensaje: 'Changes saved.' };
	},

	/*
	 * «Instalar un sensor aquí» (§5.3): da de alta un sensor remoto que pasa a
	 * ser el de este destino, sin crear otro. Como en Sensores, solo quien
	 * administra la consola, que es quien da de alta sensores.
	 */
	instalar: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const nombre = String(f.get('nombre') ?? '').trim();
		const v = { id: identificador(String(f.get('id') ?? ''), nombre), nombre };
		const ip = String(f.get('ip') ?? '').trim();
		/* En qué IP ve esa máquina a la consola, si no resuelve su nombre. */
		const consolaIp = String(f.get('consolaIp') ?? '').trim();
		const fallo = (status: number, texto: string) =>
			fail(status, { accion: 'instalar' as const, error: texto, ...v, ip, consolaIp });
		if (!v.id) return fallo(400, SIN_IDENTIFICADOR);
		if (!v.nombre) return fallo(400, 'The name is required.');
		try {
			const linea = await altaSensorRemoto(u.correo, v, params.id, ip, consolaIp);
			if (!linea)
				return fallo(
					400,
					'A sensor with that identifier already exists and is in use. Choose another identifier, or remove that sensor in Sensors first: a removed sensor can be enrolled again with its identifier.'
				);
			return { linea, para: v.id, consola: nombreConsola(), fija: consolaIp || null };
		} catch (e) {
			if (e instanceof DestinoNoDisponible) return fallo(409, e.message);
			if (e instanceof ErrorCliente) return fallo(400, e.message);
			return fallo(500, (e as Error).message);
		}
	},

	/*
	 * Cortar ya el token de un sensor remoto, para cuando se sospecha que se ha
	 * filtrado: el que tenía deja de valer en ese momento, y también el que
	 * estuviera pendiente de estrenar. El sensor queda fuera hasta que se pega una
	 * línea de instalación nueva en su máquina. El del propio nodo no se corta
	 * desde aquí: no tiene línea con la que volver.
	 */
	cortarToken: async ({ params, request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const destino = await fichaDestino(params.id);
		if (!destino) error(404, 'That target does not exist.');
		const f = await request.formData();
		if (!destino.sensor?.remoto)
			return fail(400, {
				accion: 'cortar' as const,
				error: 'Only the token of a remote sensor can be revoked from here.'
			});
		if (f.get('entiendo') !== 'si')
			return fail(400, {
				accion: 'cortar' as const,
				error: 'Tick the box to confirm: the sensor stops reporting until you reinstall it.'
			});
		if (!(await regenerarToken(u.correo, destino.sensor.id)))
			return fail(400, { accion: 'cortar' as const, error: 'That sensor no longer exists.' });
		return {
			accion: 'cortar' as const,
			mensaje:
				'Token revoked. The sensor is out until you generate a new install line in Sensors and run it on its machine.'
		};
	},
	baja: async ({ params, locals }) => {
		const u = exigir(locals, 'desplegar');
		const r = await darDeBajaDestino(u.correo, params.id);
		if (r === 'borrado') redirect(303, '/sensors?baja');
		if (r === 'no-existe') error(404, 'That target does not exist.');
		return fail(400, {
			accion: 'baja' as const,
			error:
				r === 'tiene sensor'
					? 'This target has a sensor: it is removed by removing its sensor, in Sensors.'
					: 'Remove its honeypots first.'
		});
	}
};

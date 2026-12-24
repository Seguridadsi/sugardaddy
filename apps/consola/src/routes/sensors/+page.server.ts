// SPDX-License-Identifier: AGPL-3.0-only
import { fail } from '@sveltejs/kit';
import { estadoSensoresMtls, leerPolitica } from '#lib/server/ca-sensores.ts';
import { SIN_IDENTIFICADOR, identificador } from '#lib/identificador.ts';
import { esEntorno } from '#lib/entorno.ts';
import { exigir } from '#lib/server/auth/permisos.ts';
import { redDelFormulario } from '#lib/red.ts';
import {
	cambiarEntorno,
	cambiarRed,
	cambiarRegistrarPropio,
	retirarSensor,
	sensores,
	ultimaCuarentena
} from '#lib/server/gestion.ts';
import { listaDestinos } from '#lib/server/destinos.ts';
import { esCommunity } from '#lib/server/edicion.ts';
import {
	ErrorCliente,
	altaSensorRemoto,
	consolaParaAlta,
	lineaSensorRemoto
} from '#lib/server/sensores-remotos.ts';
import { nombreConsola } from '#lib/server/direccion-consola.ts';
import { esLocal, quitarSensorDelAcceso } from '#lib/server/acceso.ts';
import { normalizarIp } from '#lib/server/pruebas.ts';
import { silenciosPorObjeto } from '#lib/server/alcance-ficha.ts';
import { coberturaDeAhora } from '#lib/server/mantenimiento.ts';
import { serieDe, ultimasMuestras } from '#lib/server/salud-maquina.ts';
import { estadoCanario } from '#lib/server/canario-estado.ts';
import { estadoTareas, queHace } from '#lib/server/tareas.ts';
import { sensoresActivos } from '#lib/sensores-activos.ts';
import { db, schema as esquema } from '#lib/server/db/index.ts';

/*
 * La pestaña «Health» (salud-maquina.ts): la última muestra de cada sensor y,
 * del que se mira, su serie de 24 horas o 7 días. Solo si se abre esa pestaña.
 */
async function salud(url: URL, ids: string[]) {
	if (url.searchParams.get('tab') !== 'health') return null;
	const ultimas = await ultimasMuestras();
	const pedido = url.searchParams.get('sensor');
	const sensor = pedido && ids.includes(pedido) ? pedido : (ids[0] ?? null);
	const rango = url.searchParams.get('range') === '7d' ? '7d' : '24h';
	const trampas = await db
		.select({ id: esquema.trampas.id, nombre: esquema.trampas.nombre })
		.from(esquema.trampas);
	return {
		sensor,
		rango: rango as '24h' | '7d',
		ultimas: Object.fromEntries(
			[...ultimas].map(([id, m]) => [id, { ...m, cuando: m.cuando.toISOString() }])
		),
		serie: sensor ? await serieDe(sensor, rango) : [],
		nombresTrampa: Object.fromEntries(trampas.map((t) => [t.id, t.nombre])),
		/* La última comprobación de punta a punta de cada trampa (canario.ts). */
		canario: Object.fromEntries(
			(await estadoCanario()).map((c) => [
				c.trampa,
				{
					cuando: c.cuando.toISOString(),
					clave: c.clave,
					texto: c.texto,
					fallos: c.fallos,
					ultimoOk: c.ultimoOk?.toISOString() ?? null,
					segundos: c.segundos
				}
			])
		),
		/* Las tareas en segundo plano de esta consola (tareas.ts). Sin el error: va al registro. */
		tareas: estadoTareas().map((t) => ({
			nombre: t.nombre,
			que: queHace(t.nombre),
			cadaMs: t.cadaMs,
			desde: t.desde,
			ultimoOk: t.ultimoOk,
			fallos: t.fallos
		}))
	};
}

export const load = async ({ url }) => {
	const destinos = await listaDestinos();
	const lista = await sensores();
	return {
		salud: await salud(
			url,
			sensoresActivos(lista).map((x) => x.id)
		),
		ahora: Date.now(),
		baja: url.searchParams.has('baja'),
		/* En community no se añaden destinos a mano (no hay señuelos manuales): sin su sección. */
		community: esCommunity(),
		sensores: lista,
		/*
		 * Para el alta de un sensor que no resuelve el nombre de la consola: la IP por
		 * la que entra quien mira, si entra por IP (sensores-remotos.ts, ipDeConsola).
		 */
		consola: consolaParaAlta(url.hostname),
		/* Por qué salidas de avisos no sale lo de cada sensor (lib/alcance.ts). */
		silencios: (await silenciosPorObjeto()).sensores,
		/* Los sensores en una ventana de mantenimiento en curso, y hasta cuándo (mantenimiento.ts). */
		mantenimiento: await (async () => {
			const c = await coberturaDeAhora();
			const hasta = new Map(c.ventanas.map((v) => [v.id, v.hasta.getTime()]));
			return Object.fromEntries(
				[...c.sensores].map(([sensor, ventanas]) => [
					sensor,
					new Date(Math.max(...ventanas.map((v) => hasta.get(v) ?? 0))).toISOString()
				])
			) as Record<string, string>;
		})(),
		cuarentena: await ultimaCuarentena(),
		/* La ficha de la máquina de cada sensor, y los destinos sin sensor (un servidor, un NAS, una cuenta de nube). */
		fichas: Object.fromEntries(destinos.flatMap((d) => (d.sensor ? [[d.sensor.id, d.id]] : []))),
		sinSensor: destinos.filter((d) => !d.sensor),
		/* Sensores remotos que aún entran sin certificado de cliente (docs/diseno/mtls-sensores.md). */
		sinCertificado: (await estadoSensoresMtls()).filter(
			(f) => f.estado === 'sin-certificado' || f.estado === 'sin-usar' || f.estado === 'caducado'
		).length,
		politicaMtls: await leerPolitica()
	};
};

export const actions = {
	crear: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const nombre = String(f.get('nombre') ?? '').trim();
		/*
		 * Dónde está: uno expuesto a internet no debe proponer nombres con el dominio
		 * interno del cliente, y eso depende de que se sepa desde el primer honeypot.
		 */
		const donde = String(f.get('entorno') ?? '');
		const v = {
			id: identificador(String(f.get('id') ?? ''), nombre),
			nombre,
			entorno: esEntorno(donde) ? donde : null
		};
		/* La IP de su máquina: con el acceso a la consola limitado, entra en la lista. */
		const ip = String(f.get('ip') ?? '').trim();
		/* En qué IP ve esa máquina a la consola, si no resuelve su nombre. */
		const consolaIp = String(f.get('consolaIp') ?? '').trim();
		const escrito = { ...v, ip, consolaIp };
		if (!v.id) return fail(400, { error: SIN_IDENTIFICADOR, ...escrito });
		if (!v.nombre) return fail(400, { error: 'The name is required.', ...escrito });
		try {
			const linea = await altaSensorRemoto(u.correo, v, undefined, ip, consolaIp);
			if (!linea)
				return fail(400, {
					error:
						'A sensor with that identifier already exists and is in use. Choose another identifier, or remove that sensor in Sensors first: a removed sensor can be enrolled again with its identifier.',
					...escrito
				});
			return { linea, para: v.id, consola: nombreConsola(), fija: consolaIp || null };
		} catch (e) {
			return fail(e instanceof ErrorCliente ? 400 : 500, {
				error: (e as Error).message,
				...escrito
			});
		}
	},
	linea: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const id = String(f.get('id'));
		try {
			/* Sin el campo en el formulario, vale la IP de la consola que se indicó la última vez. */
			const consolaIp = f.has('consolaIp') ? String(f.get('consolaIp')).trim() : undefined;
			const linea = await lineaSensorRemoto(
				u.correo,
				id,
				String(f.get('ip') ?? '').trim(),
				consolaIp
			);
			if (!linea) return fail(404, { error: 'That sensor is not remote.' });
			const [x] = (await sensores()).filter((y) => y.id === id);
			return { linea, para: id, consola: nombreConsola(), fija: x?.consolaIp ?? null };
		} catch (e) {
			return fail(e instanceof ErrorCliente ? 400 : 500, {
				error: (e as Error).message,
				cambiando: id
			});
		}
	},
	red: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const id = String(f.get('id'));
		const r = redDelFormulario(f);
		if ('error' in r) return fail(400, { error: r.error, cambiando: id });
		if (!(await cambiarRed(u.correo, id, r)))
			return fail(404, { error: 'That sensor no longer exists or has been removed.' });
		return { mensaje: 'Sensor network saved.' };
	},
	entorno: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const id = String(f.get('id'));
		const v = String(f.get('entorno') ?? '');
		/* Vacío = sin entorno (null); cualquier otra cosa tiene que ser uno de los tres válidos. */
		const entorno = v === '' ? null : esEntorno(v) ? v : undefined;
		if (entorno === undefined) return fail(400, { error: 'Invalid environment.', cambiando: id });
		if (!(await cambiarEntorno(u.correo, id, entorno)))
			return fail(404, { error: 'That sensor no longer exists or has been removed.' });
		return { mensaje: 'Sensor environment saved.' };
	},
	registrarPropio: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const registrar = f.get('registrar') === 'si';
		if (!(await cambiarRegistrarPropio(u.correo, String(f.get('id')), registrar)))
			return fail(404, { error: 'That sensor no longer exists or has been removed.' });
		return {
			mensaje: registrar
				? 'The sensor will record connections from its own machine.'
				: 'The sensor will stop recording connections from its own machine.'
		};
	},
	retirar: async ({ request, locals, getClientAddress }) => {
		const u = exigir(locals, 'ajustes');
		const id = String((await request.formData()).get('id'));
		const r = await retirarSensor(u.correo, id);
		if (r === 'tiene trampas') return fail(400, { error: 'Remove its honeypots first.' });
		/* Su máquina deja de poder entrar al puerto de la consola (salvo que eso deje fuera a quien lo borra). */
		let ip: string | null = null;
		try {
			ip = normalizarIp(getClientAddress());
		} catch {
			ip = null;
		}
		await quitarSensorDelAcceso(u.correo, id, ip, esLocal(ip));
		return {
			mensaje:
				r === 'desactivado'
					? 'Sensor removed. It had recorded events, so its history is kept: it stays in the list as "Removed" and can no longer connect. To bring it back, enroll it again with the same identifier.'
					: 'Sensor removed.'
		};
	}
};

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Ajustes → API: los tokens personales y las cuentas de servicio de la API
 * pública y del MCP de control (lib/server/api/tokens.ts), cortar todo el
 * acceso por la API de una vez, las peticiones de despliegue del MCP guiado
 * (lib/server/api/peticiones.ts) y cómo conectar un cliente. Solo
 * administradores: ver la lista también, porque dice quién tiene acceso por
 * máquina al nodo. Aprobar una petición se hace solo aquí, con la sesión de
 * un administrador: ningún token llega a estas acciones.
 */
import { fail } from '@sveltejs/kit';
import { exigir } from '#lib/server/auth/permisos.ts';
import {
	AVISO_CADUCIDAD_DIAS,
	CADUCIDADES_DIAS,
	CADUCIDADES_SERVICIO_DIAS,
	CADUCIDAD_MAX_ENTRA_DIAS,
	CADUCIDAD_SERVICIO_DEFECTO,
	GRACIAS_ROTAR_HORAS,
	LIMITE_ESCRITURAS_POR_MINUTO,
	LIMITE_POR_MINUTO,
	MAX_CUENTAS_SERVICIO,
	MAX_REDES,
	MAX_TOKENS_ACTIVOS,
	MAX_NOMBRE,
	VIGENCIA_ENTRA_DIAS,
	crearCuentaServicio,
	crearToken,
	creadorVigente,
	esCreadorLocal,
	listarTokens,
	revocarTodo,
	rotarCuentaServicio,
	ultimaEntrada,
	revocarToken,
	CADUCIDAD_MAX_DESPLEGAR_DIAS
} from '#lib/server/api/tokens.ts';
import {
	LIMITE_POR_HORA as DESPLEGAR_POR_HORA,
	LIMITE_POR_MINUTO as DESPLEGAR_POR_MINUTO
} from '#lib/server/api/desplegar.ts';
import {
	DESCRIPCION,
	HERRAMIENTAS_DESPLEGAR,
	HERRAMIENTAS_ESCRIBIR,
	HERRAMIENTAS_PROBAR,
	HERRAMIENTAS_LEER as HERRAMIENTAS,
	HERRAMIENTAS_PROPONER,
	permitidas
} from '#lib/server/api/herramientas.ts';
import {
	CADUCIDAD_PETICION_DIAS,
	MAX_PENDIENTES_POR_TOKEN,
	aprobarPeticion,
	listarPeticiones,
	rechazarPeticion
} from '#lib/server/api/peticiones.ts';

export const load = async ({ locals, url }) => {
	const u = exigir(locals, 'ajustes');
	const ahora = new Date();
	const tokens = await listarTokens();
	/* Cada creador una vez: si sigue valiendo y cuándo entró por última vez (solo los de tokens personales). */
	const creadores = new Map<string, { motivo: string | null; ultima: Date | null }>();
	for (const oid of new Set(tokens.filter((t) => t.tipo === 'personal').map((t) => t.creadorOid)))
		creadores.set(oid, {
			motivo: await creadorVigente(oid, ahora),
			ultima: await ultimaEntrada(oid)
		});
	const entra = !!u.oid && !esCreadorLocal(u.oid);
	return {
		ahora: ahora.getTime(),
		/* La dirección con la que el administrador ve la consola es la que usará su cliente. */
		origen: url.origin,
		/* Con una cuenta de Entra, la caducidad es obligatoria y de 90 días como mucho. */
		caducidades: entra
			? CADUCIDADES_DIAS.filter((d) => d <= CADUCIDAD_MAX_ENTRA_DIAS)
			: CADUCIDADES_DIAS,
		entra,
		maxNombre: MAX_NOMBRE,
		maxActivos: MAX_TOKENS_ACTIVOS,
		limite: LIMITE_POR_MINUTO,
		vigenciaEntra: VIGENCIA_ENTRA_DIAS,
		maxEntra: CADUCIDAD_MAX_ENTRA_DIAS,
		herramientas: HERRAMIENTAS,
		herramientasProponer: HERRAMIENTAS_PROPONER,
		herramientasEscribir: HERRAMIENTAS_ESCRIBIR,
		herramientasProbar: HERRAMIENTAS_PROBAR,
		herramientasDesplegar: HERRAMIENTAS_DESPLEGAR,
		maxDesplegar: CADUCIDAD_MAX_DESPLEGAR_DIAS,
		desplegarPorMinuto: DESPLEGAR_POR_MINUTO,
		desplegarPorHora: DESPLEGAR_POR_HORA,
		descripcionHerramientas: DESCRIPCION,
		limiteEscrituras: LIMITE_ESCRITURAS_POR_MINUTO,
		caducidadesServicio: CADUCIDADES_SERVICIO_DIAS,
		caducidadServicio: CADUCIDAD_SERVICIO_DEFECTO,
		maxServicio: MAX_CUENTAS_SERVICIO,
		maxRedes: MAX_REDES,
		gracias: GRACIAS_ROTAR_HORAS,
		avisoDias: AVISO_CADUCIDAD_DIAS,
		caducidadPeticion: CADUCIDAD_PETICION_DIAS,
		maxPendientes: MAX_PENDIENTES_POR_TOKEN,
		/* Solo en su pestaña: revalidar cada pendiente cuesta, y las demás no la usan. */
		peticiones: url.searchParams.get('tab') === 'requests' ? await listarPeticiones(ahora) : [],
		/* Sin identidad propia (emergencia, soporte, desarrollo) no se crean: se dice antes de rellenar. */
		puedeCrear: !!u.oid && !u.emergencia && !u.soporte,
		tokens: tokens.map((t) => {
			const servicio = t.tipo === 'servicio';
			/* Una cuenta de servicio no depende de su creador: ni motivo ni última entrada suya. */
			const c = servicio
				? { motivo: null, ultima: null }
				: (creadores.get(t.creadorOid) ?? { motivo: null, ultima: null });
			const caducada = !!t.caduca && t.caduca <= ahora;
			return {
				tipo: t.tipo,
				redes: t.redes ?? [],
				ultimaIp: t.ultimaIp,
				rotado: t.rotado?.toISOString() ?? null,
				rotadoPor: t.rotadoPor,
				/* De quién depende: quien la rotó por última vez o, si nadie, quien la creó. */
				propietario: t.propietarioNombre ?? t.creadorNombre,
				propietarioCorreo: t.propietarioCorreo ?? t.creadorCorreo,
				anteriorHasta:
					t.anteriorHasta && t.anteriorHasta > ahora ? t.anteriorHasta.toISOString() : null,
				/* Caduca pronto (en AVISO_CADUCIDAD_DIAS): se avisa en su pestaña. */
				porCaducar:
					!t.revocado &&
					!caducada &&
					!!t.caduca &&
					t.caduca.getTime() - ahora.getTime() <= AVISO_CADUCIDAD_DIAS * 86_400_000,
				id: t.id,
				nombre: t.nombre,
				prefijo: t.prefijo,
				alcance: t.alcance,
				/* Limitado a unas herramientas: cuáles; null, todas las de su alcance. */
				herramientas: t.herramientas ? permitidas(t) : null,
				creador: t.creadorNombre,
				creadorCorreo: t.creadorCorreo,
				creadorEntra: !esCreadorLocal(t.creadorOid),
				creadorUltimaEntrada: c.ultima?.toISOString() ?? null,
				creado: t.creado.toISOString(),
				caduca: t.caduca?.toISOString() ?? null,
				ultimoUso: t.ultimoUso?.toISOString() ?? null,
				revocado: t.revocado?.toISOString() ?? null,
				revocadoPor: t.revocadoPor,
				/* Por qué no vale aunque no esté revocado ni caducado (su creador), en inglés como la auditoría. */
				motivo: t.revocado || (t.caduca && t.caduca <= ahora) ? null : c.motivo,
				estado: t.revocado
					? ('revoked' as const)
					: t.caduca && t.caduca <= ahora
						? ('expired' as const)
						: c.motivo
							? ('suspended' as const)
							: ('active' as const)
			};
		})
	};
};

/* «Limit to these tools» sin marcar: sin lista (todas las de su alcance). */
const herramientasPedidas = (f: FormData) =>
	f.get('limitar') === 'si' ? f.getAll('herramienta').map(String) : null;

export const actions = {
	crear: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const r = await crearToken(u, {
			nombre: String(f.get('nombre') ?? ''),
			caducaDias: Number(f.get('caduca') ?? 0),
			proponer: f.get('proponer') === 'si',
			escribir: f.get('escribir') === 'si',
			probar: f.get('probar') === 'si',
			desplegar: f.get('desplegar') === 'si',
			herramientas: herramientasPedidas(f)
		});
		if (!r.ok) return fail(400, { error: r.error });
		return { creado: { token: r.token, nombre: String(f.get('nombre') ?? '').trim() } };
	},
	/* Aprobar despliega por el alta normal, con este administrador en la auditoría. */
	aprobar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const r = await aprobarPeticion(u, String((await request.formData()).get('id') ?? ''));
		if (!r.ok) return fail(400, { error: r.error, errores: r.errores ?? [] });
		const mal = r.resultado?.filter((x) => x.resultado === 'fallida').length ?? 0;
		return {
			mensaje: mal
				? `Request approved. ${mal} of ${r.resultado!.length} decoys could not be deployed: see the request.`
				: 'Request approved: its decoys are being deployed. Follow them in Honeypots.'
		};
	},
	rechazar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const r = await rechazarPeticion(u, String((await request.formData()).get('id') ?? ''));
		return r.ok
			? { mensaje: 'Request rejected. Nothing was deployed.' }
			: fail(400, { error: r.error });
	},
	revocar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const ok = await revocarToken(u.correo, String((await request.formData()).get('id') ?? ''));
		return ok
			? { mensaje: 'Revoked. Requests with it are refused from now on.' }
			: fail(404, { error: 'That token does not exist or was already revoked.' });
	},
	crearServicio: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		const nombre = String(f.get('nombre') ?? '');
		const r = await crearCuentaServicio(u, {
			nombre,
			caducaDias: Number(f.get('caduca') ?? CADUCIDAD_SERVICIO_DEFECTO),
			proponer: f.get('proponer') === 'si',
			escribir: f.get('escribir') === 'si',
			probar: f.get('probar') === 'si',
			redes: String(f.get('redes') ?? ''),
			herramientas: herramientasPedidas(f)
		});
		if (!r.ok) return fail(400, { error: r.error });
		return { creadoServicio: { token: r.token, nombre: nombre.trim(), rotado: false, gracia: 0 } };
	},
	/* Cualquier administrador rota cualquier cuenta de servicio. */
	rotar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const f = await request.formData();
		/* Sin elegir, el secreto anterior deja de valer ya. */
		const r = await rotarCuentaServicio(u, String(f.get('id') ?? ''), Number(f.get('gracia') ?? 0));
		if (!r.ok) return fail(400, { error: r.error });
		return {
			creadoServicio: {
				token: r.token,
				nombre: String(f.get('nombre') ?? '').slice(0, MAX_NOMBRE),
				rotado: true,
				gracia: Number(f.get('gracia'))
			}
		};
	},
	/* Emergencia: todo lo de la API deja de valer, tokens personales y cuentas de servicio. */
	revocarTodo: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		if ((await request.formData()).get('confirmar') !== 'REVOKE')
			return fail(400, { error: 'Type REVOKE to confirm.' });
		const n = await revocarTodo(u.correo);
		return {
			mensaje: n
				? `All API access revoked: ${n} ${n === 1 ? 'token or service account' : 'tokens and service accounts'}.`
				: 'There was no active API access to revoke.'
		};
	}
};

// SPDX-License-Identifier: AGPL-3.0-only
import { error, redirect } from '@sveltejs/kit';
import type { Handle, ServerInit } from '@sveltejs/kit/hooks';
import { dev } from '$app/env';
import { env } from '#lib/server/entorno.ts';
import { rutaNueva } from '#lib/rutas-antiguas.ts';
import { esPublica } from '#lib/rutas-publicas.ts';
import { RUTA_SESION } from '#lib/sesion-caducada.ts';
import { leer, traeSesion } from '#lib/server/auth/sesion.ts';
import { altaAutomatica, latir } from '#lib/server/canal.ts';
import { partnerAlDia } from '#lib/server/catalogo-partner.ts';
import { listasPorRegistro, renovar } from '#lib/server/registro.ts';
import { CADA_COMPARTIR_MS, compartirAgentesIa } from '#lib/server/compartir-agentes.ts';
import { cargarGuardadas, porRegistro } from '#lib/server/agentes-ataque/sincronizar.ts';
import { confianza } from '#lib/server/claves.ts';
import { purgar } from '#lib/server/conservacion.ts';
import { sellar } from '#lib/server/auditoria-cadena.ts';
import { rellenarSiHaceFalta } from '#lib/server/credenciales.ts';
import { precalentarPantallas } from '#lib/server/precalentar.ts';
import { reclasificarRepetidosRotos } from '#lib/server/repetidos-rotos.ts';
import { comprobarVersiones } from '#lib/server/actualizaciones.ts';
import { enviarWebhookPendientes } from '#lib/server/webhook.ts';
import {
	cortafuegosConfirma,
	cortafuegosReciente,
	accesoParaFiltrar,
	puedeEntrar
} from '#lib/server/acceso.ts';
import { normalizarIp } from '#lib/server/pruebas.ts';
import { ponerCabeceras } from '#lib/server/cabeceras.ts';
import { csrfRechazada, respuestaCsrf } from '#lib/server/origen-formularios.ts';
import { nombrePublicoActivo } from '#lib/server/nombre-publico.ts';
import { apuntarConexion, extremo, vieneDeCaddy } from '#lib/server/proxy-caddy.ts';
import { vigilarSoporte } from '#lib/server/soporte.ts';
import { vigilarMantenimiento } from '#lib/server/mantenimiento.ts';
import { vigilarColocaciones } from '#lib/server/colocaciones-vigia.ts';
import { grabar } from '#lib/server/soporte-registro.ts';
import { desactivarInactivas } from '#lib/server/revision-accesos.ts';
import { separacionCredenciales } from '#lib/server/banca.ts';
import { separarCredenciales } from '#lib/permisos.ts';
import { tarea } from '#lib/server/tareas.ts';
import { csrfRechaza } from '#lib/server/csrf.ts';
import { CADA_RECLASIFICAR_MS, reclasificarQuien } from '#lib/server/reclasificar-quien.ts';
import { CADA_MIRAR_MS, PRIMERA_MS, enviarEstadisticas } from '#lib/server/estadisticas-uso.ts';

/*
 * El latido hacia el panel central sale del servidor de la consola, no del
 * navegador: late aunque nadie tenga la consola abierta.
 */
const CADA = Number(env.LATIDO_SEGUNDOS ?? 60) * 1000;
export const init: ServerInit = () => {
	/*
	 * Las trampas del partner de este nodo, en memoria desde el arranque y al día cada
	 * minuto (su certificado caduca): el catálogo se lee sin esperar a la base.
	 */
	const cp = globalThis as { __partner?: ReturnType<typeof setInterval> };
	clearInterval(cp.__partner);
	const partner = tarea('partner', 60_000, partnerAlDia);
	partner();
	cp.__partner = setInterval(partner, 60_000);
	/* Las listas de ThreatDefence que se bajaron antes de este arranque, si son más nuevas. */
	void cargarGuardadas().catch((e) => console.error('[agentes-ataque]', e));
	const g = globalThis as { __latido?: ReturnType<typeof setInterval> };
	if (g.__latido) clearInterval(g.__latido);
	g.__latido = setInterval(() => void latir(), CADA);
	g.__latido.unref?.();
	/* Primer arranque tras el instalador: alta en el panel, con reintentos. */
	const intentar = async (n: number) => {
		if (!(await altaAutomatica().catch(() => false)) && n < 40)
			setTimeout(() => void intentar(n + 1), 30_000);
	};
	void intentar(0);
	/* Los eventos de antes de esta versión no tenían la contraseña aparte. */
	void rellenarSiHaceFalta().catch((e) => console.error('[credenciales]', e));
	/* Repetidos viejos que dejaban al sensor «degraded» sin serlo (repetidos-rotos.ts). */
	void reclasificarRepetidosRotos()
		.then((n) => n && console.log(`[cuarentena] ${n} repetidos viejos pasan a duplicado`))
		.catch((e) => console.error('[cuarentena]', e));
	/*
	 * Cada hora, los eventos y la auditoría que pasan de su plazo de conservación y,
	 * después, el sello de la cabeza de la auditoría (auditoria-cadena.ts).
	 */
	const borrar = tarea('conservacion', 60 * 60_000, async () => {
		/* El sello va aunque falle el borrado, como antes; el fallo cuenta igual. */
		const purgado = await purgar().then(
			() => null,
			(e: unknown) => e
		);
		await sellar();
		if (purgado) throw purgado;
	});
	const h = globalThis as { __conservacion?: ReturnType<typeof setInterval> };
	if (h.__conservacion) clearInterval(h.__conservacion);
	h.__conservacion = setInterval(borrar, 60 * 60_000);
	h.__conservacion.unref?.();
	borrar();
	/* Aviso de versión nueva (solo nodos sin gestión): mira el repo público cada tanto. */
	const comprobar = tarea('actualizaciones', 6 * 60 * 60_000, async () => {
		/* Y, en Community con actualización automática, la versión firmada: si toca, queda pendiente. */
		const versiones = comprobarVersiones();
		/* Registro de Community: renueva su licencia cuando le toca. Falla cerrado y aparte. */
		void renovar().catch((e) => console.error('[registro]', e));
		/* Y las listas de ThreatDefence más nuevas, si las hay (304 si no). Nunca lanza. */
		void porRegistro({ publicacion: confianza(), pedir: listasPorRegistro });
		await versiones;
	});
	const a = globalThis as { __actualizaciones?: ReturnType<typeof setInterval> };
	if (a.__actualizaciones) clearInterval(a.__actualizaciones);
	a.__actualizaciones = setInterval(comprobar, 6 * 60 * 60_000);
	a.__actualizaciones.unref?.();
	setTimeout(comprobar, 20_000);
	/*
	 * Community registrado: cada hora, las IP de los agentes de IA de ataque que han tocado
	 * sus trampas, al panel (compartir-agentes.ts). Solo si el ajuste está encendido.
	 */
	const compartir = tarea('compartir', CADA_COMPARTIR_MS, compartirAgentesIa);
	const ca = globalThis as { __compartir?: ReturnType<typeof setInterval> };
	if (ca.__compartir) clearInterval(ca.__compartir);
	ca.__compartir = setInterval(compartir, CADA_COMPARTIR_MS);
	ca.__compartir.unref?.();
	setTimeout(compartir, 10 * 60_000).unref?.();
	/* Con reglas nuevas de quienEs, lo ya guardado se vuelve a mirar (reclasificar-quien.ts). */
	const reclasificar = tarea('reclasificar-quien', CADA_RECLASIFICAR_MS, () => reclasificarQuien());
	const rq = globalThis as { __reclasificar?: ReturnType<typeof setInterval> };
	if (rq.__reclasificar) clearInterval(rq.__reclasificar);
	rq.__reclasificar = setInterval(reclasificar, CADA_RECLASIFICAR_MS);
	rq.__reclasificar.unref?.();
	setTimeout(reclasificar, 15 * 60_000).unref?.();
	/* Webhook de eventos: cada medio minuto, dispara los nuevos a la URL del
	 * cliente si está activo (best-effort; la fiabilidad la pone él). */
	const enviarWebhook = tarea('webhook', 30_000, enviarWebhookPendientes);
	const w = globalThis as { __webhook?: ReturnType<typeof setInterval> };
	if (w.__webhook) clearInterval(w.__webhook);
	w.__webhook = setInterval(enviarWebhook, 30_000);
	w.__webhook.unref?.();
	/*
	 * Inventario de colocaciones (D7): cada minuto, retirar lo caducado y, con un conector
	 * (SharePoint y OneDrive, D3), colocar, retirar, rotar y comprobar lo suyo.
	 */
	const colocaciones = tarea('colocaciones', 60_000, vigilarColocaciones);
	const col = globalThis as { __colocaciones?: ReturnType<typeof setInterval> };
	if (col.__colocaciones) clearInterval(col.__colocaciones);
	col.__colocaciones = setInterval(colocaciones, 60_000);
	col.__colocaciones.unref?.();
	/* Las cifras caras de las pantallas, calculadas antes de que entre nadie (precalentar.ts). */
	setTimeout(() => void precalentarPantallas(), 10_000).unref?.();
	/* Ventanas de mantenimiento: cada minuto, el aviso de las que empiezan y el resumen de las que acaban. */
	const mant = tarea('mantenimiento', 60_000, vigilarMantenimiento);
	const mt = globalThis as { __mantenimiento?: ReturnType<typeof setInterval> };
	if (mt.__mantenimiento) clearInterval(mt.__mantenimiento);
	mt.__mantenimiento = setInterval(mant, 60_000);
	mt.__mantenimiento.unref?.();
	/* El acceso de soporte se cierra solo al caducar, aunque nadie tenga la consola abierta. */
	const sop = tarea('soporte', 60_000, vigilarSoporte);
	const so = globalThis as { __soporte?: ReturnType<typeof setInterval> };
	if (so.__soporte) clearInterval(so.__soporte);
	so.__soporte = setInterval(sop, 60_000);
	so.__soporte.unref?.();
	/* Revisión de accesos: cada hora, las cuentas que pasan del plazo sin entrar se desactivan. */
	const inactivas = tarea('accesos', 60 * 60_000, desactivarInactivas);
	const ra = globalThis as { __revisionAccesos?: ReturnType<typeof setInterval> };
	if (ra.__revisionAccesos) clearInterval(ra.__revisionAccesos);
	ra.__revisionAccesos = setInterval(inactivas, 60 * 60_000);
	ra.__revisionAccesos.unref?.();
	setTimeout(inactivas, 2 * 60_000).unref?.();
	/*
	 * Estadísticas de uso anónimas de Community (estadisticas-uso.ts): cada 6 horas se mira si
	 * toca el aviso del día. Best-effort y fuera de las tareas de salud: nunca lanza ni avisa.
	 */
	const estadisticas = () => void enviarEstadisticas();
	const eu = globalThis as { __estadisticas?: ReturnType<typeof setInterval> };
	if (eu.__estadisticas) clearInterval(eu.__estadisticas);
	eu.__estadisticas = setInterval(estadisticas, CADA_MIRAR_MS);
	eu.__estadisticas.unref?.();
	setTimeout(estadisticas, PRIMERA_MS).unref?.();
};

export const handle: Handle = async ({ event, resolve }) => {
	/*
	 * Acceso por IP (docs/diseno/acceso-consola.md). El cortafuegos de la
	 * máquina ya tira lo que no está en la lista; esto es la segunda barrera,
	 * por si no pudo. Solo mira lo que llega por Caddy, que siempre pone
	 * X-Forwarded-For: el sensor local y el actualizador hablan directamente con
	 * consola:3000, por la red interna. Fuera de la lista, un 404 vacío. Va antes
	 * que nada, también que las rutas antiguas, para no dar pistas. Los ficheros
	 * estáticos los sirve adapter-node antes de llegar aquí: ese límite queda
	 * dicho en docs/diseno/acceso-consola.md.
	 */
	/*
	 * Las cabeceras del certificado de un sensor remoto (X-Sugardaddy-Mtls y su huella)
	 * solo las pone Caddy: se apunta por dónde llegó la petición para que ca-sensores.ts
	 * no se las crea de una conexión directa (V06). Solo en el nodo (ADDRESS_HEADER).
	 */
	if (env.ADDRESS_HEADER && event.url.pathname.startsWith('/api/sensor/')) {
		const par = extremo(event.platform);
		if (par) apuntarConexion(event.request, await vieneDeCaddy(par));
	}
	if (event.request.headers.has('x-forwarded-for')) {
		/*
		 * La cabecera solo vale si la pone Caddy (proxy-caddy.ts). En el nodo
		 * (ADDRESS_HEADER puesto), la que llega por otra conexión se rechaza.
		 */
		const par = extremo(event.platform);
		if (env.ADDRESS_HEADER && par && !(await vieneDeCaddy(par)))
			return new Response(null, { status: 400 });
		/* Sin base, cerrada: lo último conocido o la red de la máquina (accesoParaFiltrar). */
		const acceso = await accesoParaFiltrar();
		if (acceso.estado === 'restringida') {
			let ip: string | null = null;
			try {
				ip = normalizarIp(event.getClientAddress());
			} catch {
				ip = null;
			}
			const confirmado = cortafuegosConfirma(acceso, await cortafuegosReciente().catch(() => null));
			if (!puedeEntrar(ip, acceso, confirmado)) return new Response(null, { status: 404 });
		}
	}

	/*
	 * Formularios de otro sitio (CSRF): la regla de SvelteKit, que aquí se hace a mano
	 * para admitir también el nombre público del nodo (origen-formularios.ts). Como en
	 * Kit, no en desarrollo.
	 */
	if (
		!dev &&
		(await csrfRechazada(
			{
				metodo: event.request.method,
				tipo: event.request.headers.get('content-type'),
				origen: event.request.headers.get('origin'),
				propio: event.url.origin,
				host: event.request.headers.get(env.HOST_HEADER || 'host')
			},
			nombrePublicoActivo
		))
	)
		return respuestaCsrf(event.request.method, event.request.headers.get('accept'));
	/*
	 * Rutas que empiezan por «//»: un 404. Es el arreglo provisional que da
	 * GHSA-pfhg-q3qv-9q6r (redirección abierta con use:enhance) hasta SvelteKit 3;
	 * la excepción está en osv-scanner.toml.
	 */
	if (event.url.pathname.startsWith('//')) return new Response(null, { status: 404 });
	/* Lo que cambia algo y viene de otro sitio, también de una trampa en la misma IP (csrf.ts). */
	if (csrfRechaza(event.request))
		return new Response('Cross-site requests are forbidden', { status: 403 });
	/* 308: una ruta de antes del paso a inglés (rutas-antiguas.ts), con su método y su cuerpo. */
	const nueva = rutaNueva(event.url.pathname);
	if (nueva)
		return new Response(null, {
			status: 308,
			headers: { location: nueva + event.url.search }
		});

	event.locals.usuario = null;
	event.locals.modoDesarrollo = false;

	/*
	 * La sesión se lee siempre, también sin Entra configurado: así la llave de
	 * emergencia sirve justo cuando Entra no está.
	 */
	/* Traía una sesión: si ya no vale, al volver a la entrada se le dice por qué está ahí. */
	const traiaSesion = traeSesion(event.cookies);
	const pregunta = event.url.pathname === RUTA_SESION;
	const s = await leer(event.cookies, Date.now(), !pregunta);
	if (s)
		event.locals.usuario = {
			nombre: s.nombre,
			correo: s.correo,
			/* Perfil bancario: quien administra no revela credenciales (lib/server/banca.ts). */
			roles: (await separacionCredenciales()) ? separarCredenciales(s.roles) : s.roles,
			oid: s.oid,
			soporte: s.soporte,
			emergencia: s.emergencia,
			sesion: s.sesion
		};
	else if (dev) {
		/* En desarrollo, sin sesión: un usuario con todos los roles, y la barra lo dice. */
		event.locals.usuario = { nombre: 'Development', correo: 'dev@localhost', roles: ['admin'] };
		event.locals.modoDesarrollo = true;
	}

	const publico = esPublica(event.url.pathname);
	if (!publico && !event.locals.usuario) {
		if (event.request.method !== 'GET' || pregunta)
			error(
				401,
				traiaSesion
					? 'Your session has ended (it closes after a period without activity). Reload the page and sign in again.'
					: 'Sign in first'
			);
		redirect(
			303,
			`/sign-in?volverA=${encodeURIComponent(event.url.pathname + event.url.search)}${traiaSesion ? '&caducada' : ''}`
		);
	}

	const r = await resolve(event);
	ponerCabeceras(r.headers);
	/*
	 * Lo que hace el soporte de SeguridadSI queda grabado (soporte-registro.ts). Si
	 * la grabación falla, la petición ya se hizo: queda en el registro de errores.
	 */
	const u = event.locals.usuario;
	if (u?.soporte)
		await grabar({
			quien: u.correo,
			sesion: u.sesion ?? null,
			metodo: event.request.method,
			url: event.url,
			estado: r.status
		}).catch((e) => console.error('[soporte] recording', e));
	return r;
};

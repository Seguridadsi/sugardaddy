// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Cuando la sesión caduca con la consola abierta, la página se va sola a la
 * entrada. Antes no: una acción de formulario (pegar un token, guardar un ajuste)
 * recibía el 401 de hooks.server.ts y no pasaba nada a la vista, y no te
 * enterabas hasta recargar.
 *
 * Dos vías, desde el layout:
 * - toda respuesta 401 de la propia consola a una ruta que pide sesión (las
 *   acciones de formulario y los fetch de las páginas pasan por window.fetch);
 * - cada minuto, y al volver a la pestaña, una pregunta a RUTA_SESION, que no
 *   cuenta como actividad (no alarga la sesión) y da 401 si ya no hay.
 */
import { esPublica } from './rutas-publicas';

export const RUTA_SESION = '/api/sesion';
export const CADA_MS = 60_000;

/* ¿Dice esta respuesta que se acabó la sesión? Solo un 401 propio a una ruta con sesión. */
export function seAcabo(url: string, estado: number, origen: string): boolean {
	if (estado !== 401) return false;
	let u: URL;
	try {
		u = new URL(url, origen);
	} catch {
		return false;
	}
	return u.origin === origen && !esPublica(u.pathname);
}

/* A la entrada, con la vuelta a donde estaba y el aviso de por qué. */
export const entrada = (ruta: string) => `/sign-in?volverA=${encodeURIComponent(ruta)}&caducada`;

/* Lo pone en marcha el layout con sesión abierta; devuelve cómo pararlo. */
export function vigilarSesion(): () => void {
	let fuera = false;
	const salir = () => {
		if (fuera) return;
		fuera = true;
		location.assign(entrada(location.pathname + location.search));
	};
	const original = window.fetch;
	window.fetch = async (...args: Parameters<typeof fetch>) => {
		const r = await original(...args);
		if (
			seAcabo(
				r.url || String(args[0] instanceof Request ? args[0].url : args[0]),
				r.status,
				location.origin
			)
		)
			salir();
		return r;
	};
	const preguntar = () => {
		if (document.visibilityState !== 'visible') return;
		void window.fetch(RUTA_SESION, { cache: 'no-store' }).catch(() => {
			/* Sin red no se sabe: se pregunta otra vez en el siguiente minuto. */
		});
	};
	const cada = setInterval(preguntar, CADA_MS);
	document.addEventListener('visibilitychange', preguntar);
	return () => {
		clearInterval(cada);
		document.removeEventListener('visibilitychange', preguntar);
		window.fetch = original;
	};
}

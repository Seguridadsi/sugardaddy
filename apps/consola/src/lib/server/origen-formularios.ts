// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La protección CSRF de los formularios, la de SvelteKit con una excepción: el nombre
 * público del nodo (docs/diseno/nombre-publico.md).
 *
 * Con ORIGIN fijo, adapter-node da a todas las peticiones ese origen, y SvelteKit
 * rechaza un POST de formulario cuyo Origin no sea ese. Por el nombre público el
 * navegador manda `Origin: https://<nombre>`, y la lista de orígenes de confianza de
 * Kit es fija al construir la imagen. Así que la comprobación de Kit se apaga
 * (`csrf.trustedOrigins: ['*']` en vite.config.ts) y se hace aquí, en el gancho, con
 * la misma regla (is_csrf_forbidden de @sveltejs/kit 3) y una sola excepción: el
 * Origin es exactamente `https://<nombre público activo>` y la petición ha llegado
 * por ese mismo nombre (su Host). Es decir, el formulario es del mismo origen que la
 * página desde la que se manda, como en la dirección de siempre.
 */

const METODOS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const TIPOS_SIN_PREFLIGHT = [
	'application/x-www-form-urlencoded',
	'multipart/form-data',
	'text/plain',
	/* El de los formularios binarios de Kit 3 (BINARY_FORM_CONTENT_TYPE). */
	'application/x-sveltekit-formdata',
	/* `<a ping>`. */
	'text/ping'
];

/* Un tipo que el navegador manda de otro sitio sin preguntar antes (sin preflight CORS). */
function sinPreflight(tipo: string | null): boolean {
	if (!tipo) return true;
	const t = tipo.split(';', 1)[0].trim().toLowerCase();
	return TIPOS_SIN_PREFLIGHT.includes(t);
}

/* El Host sin el puerto 443 (el navegador lo omite; un proxy puede ponerlo). */
export function hostSinPuerto(host: string | null): string | null {
	if (!host) return null;
	return host.trim().toLowerCase().replace(/:443$/, '');
}

export type PeticionCsrf = {
	metodo: string;
	tipo: string | null;
	/* La cabecera Origin. */
	origen: string | null;
	/* El origen propio de la consola: event.url.origin (ORIGIN o lo que digan las cabeceras de Caddy). */
	propio: string;
	/* Por qué nombre ha llegado la petición (Host, o la cabecera HOST_HEADER si la hay). */
	host: string | null;
};

/* La regla de Kit, sin excepciones: true si Kit la rechazaría. */
export function rechazadaPorKit(p: PeticionCsrf): boolean {
	return sinPreflight(p.tipo) && METODOS.has(p.metodo.toUpperCase()) && p.origen !== p.propio;
}

/* El Origin y el Host son exactamente los del nombre público activo. */
export function porNombrePublico(p: PeticionCsrf, nombre: string | null): boolean {
	if (!nombre) return false;
	const n = nombre.toLowerCase();
	return p.origen === `https://${n}` && hostSinPuerto(p.host) === n;
}

/*
 * true si hay que rechazarla. El nombre público solo se lee (de la base) cuando la
 * regla de Kit la rechazaría: lo normal no cuesta nada.
 */
export async function csrfRechazada(
	p: PeticionCsrf,
	nombrePublico: () => Promise<string | null>
): Promise<boolean> {
	if (!rechazadaPorKit(p)) return false;
	return !porNombrePublico(p, await nombrePublico());
}

/* La misma respuesta que da Kit. */
export function respuestaCsrf(metodo: string, accept: string | null): Response {
	const message = `Cross-site ${metodo} form submissions are forbidden`;
	return accept === 'application/json'
		? Response.json({ message }, { status: 403 })
		: new Response(message, { status: 403, headers: { 'content-type': 'text/plain' } });
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El origen por el que ha llegado una petición, para lo que va atado a él: WebAuthn
 * (origen y rpID de las passkeys y las llaves de emergencia) y la vuelta de Entra y de
 * OIDC (redirect URI). docs/diseno/nombre-publico.md.
 *
 * Con ORIGIN fijo, adapter-node da a todas las peticiones ese origen en event.url, también
 * a las que llegan por el nombre público del nodo. Para esas, el navegador firma con
 * `https://<nombre>` y vuelve del proveedor de identidad a ese nombre, así que aquí se
 * devuelve ese. Solo si el Host (o la cabecera HOST_HEADER) es exactamente el nombre
 * público activo; si no, event.url.origin, como siempre. Los enlaces de los correos
 * (restablecer la contraseña…) siguen en ORIGIN: no usan esto.
 */
import { env } from '#lib/server/entorno.ts';
import { nombrePublicoActivo } from './nombre-publico';
import { hostSinPuerto } from './origen-formularios';

type Peticion = { url: URL; request: Request };

/* Puro: el origen dado el Host y el nombre público activo. */
export function origenDe(url: URL, host: string | null, nombrePublico: string | null): string {
	const h = hostSinPuerto(host);
	const n = nombrePublico?.toLowerCase();
	return n && h === n ? `https://${n}` : url.origin;
}

/*
 * El nombre público solo se lee (de la base) cuando el Host no es el de event.url: lo
 * normal no cuesta nada.
 */
export async function origenDePeticion(
	event: Peticion,
	nombrePublico: () => Promise<string | null> = nombrePublicoActivo
): Promise<string> {
	const host = event.request.headers.get(env.HOST_HEADER || 'host');
	const h = hostSinPuerto(host);
	if (!h || h === event.url.host.toLowerCase() || h === event.url.hostname.toLowerCase())
		return event.url.origin;
	return origenDe(event.url, host, await nombrePublico());
}

/* El rpID de WebAuthn para ese origen: su nombre, sin puerto. */
export const rpIdDe = (origen: string) => new URL(origen).hostname;

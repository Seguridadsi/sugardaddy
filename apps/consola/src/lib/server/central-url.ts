// SPDX-License-Identifier: AGPL-3.0-only
import { env } from '#lib/server/entorno.ts';

/* La central de serie, la de SeguridadSI, para un nodo al que nadie ha dicho otra. */
export const CENTRAL_DE_SERIE = 'https://sugardaddy-central.azurewebsites.net';

/*
 * La dirección de la central de este nodo, sin barra final, para lo que habla con ella sin
 * pasar por el canal firmado (recuperar la contraseña, el registro de Community, las
 * estadísticas, la IP pública del sensor). La misma fuente que el alta automática
 * (canal.ts): PANEL_URL, que deja el instalador y es la central que lo dio de alta (la de un
 * MSP, si la tiene propia). SUGARDADDY_PANEL_URL la sustituye a mano (desarrollo y pruebas).
 * Una variable vacía cuenta como no puesta. Sin ninguna, la de serie.
 */
export function centralDelNodo(e: Record<string, string | undefined> = env): string {
	return (e.SUGARDADDY_PANEL_URL?.trim() || e.PANEL_URL?.trim() || CENTRAL_DE_SERIE).replace(
		/\/+$/,
		''
	);
}

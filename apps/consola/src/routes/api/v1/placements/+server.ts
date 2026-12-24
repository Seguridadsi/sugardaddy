// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El inventario de colocaciones (D7): cada copia de un cebo puesta en algún
 * sitio, abierta o ya retirada. ?decoy=<id>&state=open|closed.
 */
import { leerFiltroColocaciones, servir } from '#lib/server/api/http.ts';
import { listaColocaciones } from '#lib/server/api/recursos.ts';

export const GET = (event) =>
	servir(event, () => listaColocaciones(leerFiltroColocaciones(event.url.searchParams)));

// SPDX-License-Identifier: AGPL-3.0-only
/* La ficha de una trampa, sin sus parámetros (lib/server/api/investigar.ts). */
import { servir } from '#lib/server/api/http.ts';
import { unaTrampa } from '#lib/server/api/investigar.ts';

export const GET = (event) => servir(event, () => unaTrampa(event.params.id));

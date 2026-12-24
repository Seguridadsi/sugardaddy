// SPDX-License-Identifier: AGPL-3.0-only
/* Dónde se pueden poner trampas (lib/server/api/investigar.ts). */
import { servir } from '#lib/server/api/http.ts';
import { listaDestinos } from '#lib/server/api/investigar.ts';

export const GET = (event) => servir(event, () => listaDestinos());

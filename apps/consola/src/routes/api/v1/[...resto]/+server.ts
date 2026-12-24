// SPDX-License-Identifier: AGPL-3.0-only
/* Lo que no existe en la API, en JSON como el resto: no la página de error de la consola. */
import { errorJson } from '#lib/server/api/http.ts';

const noExiste = () => errorJson(404, 'not_found', 'Unknown API resource.');
export const GET = noExiste;
export const POST = noExiste;
export const PUT = noExiste;
export const PATCH = noExiste;
export const DELETE = noExiste;

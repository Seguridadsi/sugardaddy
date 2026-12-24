// SPDX-License-Identifier: AGPL-3.0-only
import { servir } from '#lib/server/api/http.ts';
import { listaTrampas } from '#lib/server/api/recursos.ts';

/* ?sensor=<id>: solo las de ese sensor. */
export const GET = (event) =>
	servir(event, () => listaTrampas({ sensor: event.url.searchParams.get('sensor') ?? undefined }));

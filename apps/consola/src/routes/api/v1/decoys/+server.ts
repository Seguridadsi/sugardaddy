import { servir } from '$lib/server/api/http';
import { listaTrampas } from '$lib/server/api/recursos';

/* ?sensor=<id>: solo las de ese sensor. */
export const GET = (event) =>
	servir(event, () => listaTrampas({ sensor: event.url.searchParams.get('sensor') ?? undefined }));

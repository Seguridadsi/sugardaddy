import { servir } from '$lib/server/api/http';
import { listaSensores } from '$lib/server/api/recursos';

export const GET = (event) => servir(event, () => listaSensores());

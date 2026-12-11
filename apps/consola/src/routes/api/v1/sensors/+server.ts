import { servir } from '#lib/server/api/http.ts';
import { listaSensores } from '#lib/server/api/recursos.ts';

export const GET = (event) => servir(event, () => listaSensores());

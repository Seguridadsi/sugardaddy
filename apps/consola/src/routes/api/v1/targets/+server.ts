/* Dónde se pueden poner trampas (lib/server/api/investigar.ts). */
import { servir } from '$lib/server/api/http';
import { listaDestinos } from '$lib/server/api/investigar';

export const GET = (event) => servir(event, () => listaDestinos());

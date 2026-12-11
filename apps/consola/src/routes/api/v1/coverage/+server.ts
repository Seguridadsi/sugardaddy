import { servir } from '#lib/server/api/http.ts';
import { informeCobertura } from '#lib/server/api/recursos.ts';

export const GET = (event) => servir(event, () => informeCobertura());

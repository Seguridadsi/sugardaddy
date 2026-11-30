import { servir } from '$lib/server/api/http';
import { informeCobertura } from '$lib/server/api/recursos';

export const GET = (event) => servir(event, () => informeCobertura());

import { servir } from '#lib/server/api/http.ts';
import { saludSensor } from '#lib/server/api/recursos.ts';

export const GET = (event) => servir(event, () => saludSensor(event.params.id));

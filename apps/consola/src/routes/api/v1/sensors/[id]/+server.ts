import { servir } from '$lib/server/api/http';
import { saludSensor } from '$lib/server/api/recursos';

export const GET = (event) => servir(event, () => saludSensor(event.params.id));

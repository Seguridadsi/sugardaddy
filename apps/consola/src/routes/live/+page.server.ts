// SPDX-License-Identifier: AGPL-3.0-only
import { resumenEnDirecto, ultimosEventos } from '#lib/server/en-directo.ts';

export const load = async () => {
	const [eventos, resumen] = await Promise.all([ultimosEventos(), resumenEnDirecto()]);
	/* El canal sigue desde el último que se ve (o desde ahora, si no hay ninguno). */
	const desde = eventos[0] ? Date.parse(eventos[0].recibido) : Date.now();
	return { eventos, resumen, desde };
};

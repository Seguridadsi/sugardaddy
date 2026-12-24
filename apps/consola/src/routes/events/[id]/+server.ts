// SPDX-License-Identifier: AGPL-3.0-only
import { error, json } from '@sveltejs/kit';
import { visita } from '#lib/server/consultas.ts';

/* La visita a la que pertenece un evento, para desplegarla en la lista. */
export const GET = async ({ params }) => {
	if (!/^[0-9a-f-]{36}$/.test(params.id)) error(404);
	const v = await visita(params.id);
	if (!v) error(404, 'That event does not exist.');
	return json(v);
};

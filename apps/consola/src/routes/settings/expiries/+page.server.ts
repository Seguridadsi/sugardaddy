// SPDX-License-Identifier: AGPL-3.0-only
import { exigir } from '#lib/server/auth/permisos.ts';
import { caducidadesDelNodo, diasQueFaltan, estado } from '#lib/server/caducidades.ts';

/* Lo que caduca en este nodo (caducidades.ts): solo fechas, nunca un valor. */
export const load = async ({ locals }) => {
	exigir(locals, 'ajustes');
	const ahora = Date.now();
	const { lista, fallos } = await caducidadesDelNodo({ ahora });
	return {
		fallos,
		lista: lista.map((c) => ({
			clave: c.clave,
			que: c.que,
			caduca: c.caduca.toISOString(),
			dias: diasQueFaltan(c, ahora),
			estado: estado(c, ahora),
			renuevaSola: c.renuevaSola,
			remedio: c.remedio,
			enlace: c.enlace ?? null
		}))
	};
};

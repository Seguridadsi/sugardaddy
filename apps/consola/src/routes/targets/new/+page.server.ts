// SPDX-License-Identifier: AGPL-3.0-only
import { fail, redirect } from '@sveltejs/kit';
import { TIPOS_DESTINO } from '#lib/destinos.ts';
import { exigir } from '#lib/server/auth/permisos.ts';
import { crearDestino, leerFormulario, valoresDeFormulario } from '#lib/server/destinos.ts';
import { esCommunity } from '#lib/server/edicion.ts';

/* En community no hay señuelos manuales: añadir un destino a mano está oculto. */
export const load = ({ locals }) => {
	exigir(locals, 'desplegar');
	if (esCommunity()) redirect(303, '/sensors');
};

export const actions = {
	/* Un destino sin sensor, descrito con el formulario corto (§5.2). */
	default: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		if (esCommunity()) redirect(303, '/sensors');
		const f = await request.formData();
		const tipo = TIPOS_DESTINO.find((t) => t.valor === f.get('tipo'))?.valor;
		const r = leerFormulario(f, tipo ?? '');
		if (!tipo) r.errores.unshift('Type: choose an option from the list.');
		if (!tipo || r.errores.length)
			return fail(400, {
				errores: r.errores,
				tipo: String(f.get('tipo') ?? ''),
				valores: valoresDeFormulario(f)
			});
		const id = await crearDestino(u.correo, { nombre: r.nombre, tipo, descripcion: r.descripcion });
		redirect(303, `/targets/${encodeURIComponent(id)}?creado`);
	}
};

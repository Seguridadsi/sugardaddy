// SPDX-License-Identifier: AGPL-3.0-only
import { error } from '@sveltejs/kit';
import { puede, type Permiso } from '#lib/permisos.ts';

export { ROLES, type Rol } from '#lib/permisos.ts';

/* Para las acciones: un formulario no pasa por el `load`, así que cada acción se protege sola. */
export function exigir(locals: App.Locals, permiso: Permiso) {
	if (!locals.usuario) error(401, 'Sign in first');
	if (!puede(locals.usuario.roles, permiso)) error(403, 'Your role does not allow this action');
	return locals.usuario;
}

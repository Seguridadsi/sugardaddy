// SPDX-License-Identifier: AGPL-3.0-only
/* La parte de lista-condicional.ts que no necesita la base. */

/* El ETag tal como lo manda la central ("abc", W/"abc") sin comillas ni prefijo; null si no vale. */
export function limpiarEtag(crudo: string | null | undefined): string | null {
	const e = (crudo ?? '').trim().replace(/^W\//, '').replace(/"/g, '');
	return e && e.length <= 80 && /^[\x21-\x7e]+$/.test(e) ? e : null;
}

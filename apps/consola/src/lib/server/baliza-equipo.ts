// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El equipo que puso la baliza, si su URL lo lleva: las trampas que reparte Intune
 * (intune@1, docs/diseno/intune.md) añaden /d/<nombre del equipo> tras el token, y el relé
 * guarda la ruta entera. Solo letras, cifras y guiones (como lo escribe el script), hasta 63;
 * lo demás no se cree. Lo escribe quien hizo la petición: es un dato, no una prueba.
 */
export function equipoDeRuta(ruta: unknown): string | undefined {
	if (typeof ruta !== 'string') return undefined;
	return /^\/b\/[^/]+\/d\/([A-Za-z0-9-]{1,63})(?:\/|$)/.exec(ruta.split('?')[0])?.[1];
}

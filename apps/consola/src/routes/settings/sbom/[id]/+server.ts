// SPDX-License-Identifier: AGPL-3.0-only
import { error } from '@sveltejs/kit';
import { exigir } from '#lib/server/auth/permisos.ts';
import { sbomDe } from '#lib/server/sbom.ts';
import { SinSbom } from '#lib/server/sbom-verificar.ts';

/*
 * El SBOM (CycloneDX) de una de las imágenes instaladas en este nodo, leído de su registro
 * y comprobado con la clave de Cloud. Solo las de aquí: el id sale de la lista, no de la URL.
 */
export const GET = async ({ locals, params }) => {
	exigir(locals, 'ajustes');
	if (!/^[a-z0-9-]{1,80}$/.test(params.id)) error(404, 'Not found');
	let r: Awaited<ReturnType<typeof sbomDe>>;
	try {
		r = await sbomDe(params.id);
	} catch (e) {
		if (e instanceof SinSbom) error(404, `No SBOM for this image: ${e.message}.`);
		console.error('[sbom]', (e as Error).message);
		error(502, 'The registry could not be read. Try again in a few minutes.');
	}
	if (!r) error(404, 'That image is not installed on this node.');
	const nombre = `sugardaddy-${r.imagen.id}-${r.imagen.ref.digest.slice(7, 19)}.cdx.json`;
	return new Response(r.json, {
		headers: {
			'content-type': 'application/vnd.cyclonedx+json',
			'content-disposition': `attachment; filename="${nombre}"`,
			'cache-control': 'no-store'
		}
	});
};

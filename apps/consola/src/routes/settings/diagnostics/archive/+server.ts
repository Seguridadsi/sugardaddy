// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La descarga del paquete de diagnóstico (lib/server/diagnostico.ts). POST desde el
 * formulario de Ajustes → Diagnostics: la comprobación de origen de SvelteKit la cubre,
 * y un enlace de otra web no la dispara. Solo administradores; queda en la auditoría.
 * No lleva datos del cliente (ver diagnostico-formato.ts), por eso una sesión de
 * soporte de SeguridadSI también puede generarlo.
 */
import { exigir } from '#lib/server/auth/permisos.ts';
import { generarDiagnostico } from '#lib/server/diagnostico.ts';

export const POST = async ({ locals, request }) => {
	const u = exigir(locals, 'ajustes');
	const { cuerpo } = await generarDiagnostico(
		u.correo,
		(await request.formData()).get('names') === 'on'
	);
	const sello = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15);
	return new Response(cuerpo, {
		headers: {
			'content-type': 'application/json; charset=utf-8',
			'content-disposition': `attachment; filename="sugardaddy-diagnostics-${sello}Z.json"`,
			'cache-control': 'no-store',
			'x-content-type-options': 'nosniff'
		}
	});
};

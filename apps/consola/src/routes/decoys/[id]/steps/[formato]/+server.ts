// SPDX-License-Identifier: AGPL-3.0-only
import { operador } from '#lib/server/operador.ts';
import { error } from '@sveltejs/kit';
import type { FormatoPasos, PartePasos } from '@sugardaddy/contrato';
import { exigir } from '#lib/server/auth/permisos.ts';
import { FORMATOS, PARTES, descargarPasos } from '#lib/server/pasos.ts';
import { adjunto } from '#lib/server/cabeceras.ts';

/*
 * Los pasos de una trampa a mano para descargar (docs/diseno/modulo-despliegue.md
 * §6.3): el script de colocar, de retirar (?parte=retirar) o de probar
 * (?parte=probar, con el código de su prueba abierta, §8.3) en su lenguaje,
 * o el documento para la gestión de cambios (.md, .txt). Siempre lo guardado
 * al generarlos. Descargar es parte de ponerla, probarla o quitarla: lo hace
 * quien despliega, y queda en la auditoría.
 */
export const GET = async ({ params, url, locals }) => {
	const u = exigir(locals, 'desplegar');
	const formato = params.formato as FormatoPasos;
	if (!FORMATOS.includes(formato)) error(404, 'These steps cannot be downloaded in that format.');
	const parte = (url.searchParams.get('parte') ?? 'colocar') as PartePasos;
	if (!PARTES.includes(parte)) error(400, 'Choose the deploy, removal or test steps.');
	/* ?rotacion=1: los de la rotación a mano en curso, que ponen la copia nueva. */
	const rotacion = url.searchParams.get('rotacion') === '1';
	const r = await descargarPasos(u.correo, params.id, formato, parte, { rotacion });
	if (r === 'no-existe') error(404, 'That honeypot does not exist.');
	if (r === 'sin-pasos') error(404, 'This honeypot has no manual steps.');
	if (r === 'sin-prueba')
		error(400, 'Click "Test" first: the test script carries the code of that test.');
	if (r === 'otro-lenguaje')
		error(404, 'These steps use a different language: there is no script in that format.');
	if (r === 'no-cuadran')
		error(
			409,
			`The saved steps no longer match their fingerprint, so they cannot be downloaded. Contact ${await operador()}.`
		);
	if (r === 'sello-roto')
		error(
			409,
			`The saved steps are not the ones this node signed (their seal does not match), so they cannot be downloaded. Regenerate them on the honeypot's page and review them again, or contact ${await operador()}.`
		);
	if (r === 'sin-sello')
		error(
			409,
			"These steps have no seal from this node, so they cannot be downloaded: they may be from an older version or have been changed in the database. Regenerate them on the honeypot's page and review them again."
		);
	if (r === 'sello-ilegible')
		error(
			409,
			"This node can no longer verify the seal of these steps (its key for secrets, CLAVE_SECRETOS, is missing or has changed, e.g. after restoring on another machine). Regenerate the steps on the honeypot's page to seal them with the current key."
		);
	if (r === 'sin-secreto')
		error(
			409,
			'The key this honeypot\'s task signs its alerts with cannot be read on this node (its key for secrets, CLAVE_SECRETOS, is missing or has changed), so the deploy script cannot be downloaded. Click "Generate steps that sign" on its page to get a new key and new steps.'
		);
	if (r === 'secreto-viejo')
		error(
			409,
			"These steps are from an older version that put the key the honeypot's task signs its alerts with in the deploy script. Regenerate them on the honeypot's page: the new script carries a one-time enrollment code instead, and the task already in place keeps working."
		);
	return new Response(Buffer.from(r.contenido), {
		headers: {
			'content-type': r.tipo,
			'content-disposition': adjunto(r.nombre),
			'cache-control': 'no-store'
		}
	});
};

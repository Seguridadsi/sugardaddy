// SPDX-License-Identifier: AGPL-3.0-only
import { json } from '@sveltejs/kit';
import { exigirActualizador } from '#lib/server/actualizador.ts';
import { MAX_CSR, leerConTope, paraElActualizador, pasarCsr } from '#lib/server/nombre-publico.ts';

/*
 * El nombre público del nodo (docs/diseno/nombre-publico.md). El actualizador pregunta si
 * está encendido y para qué nombre, y entrega aquí su CSR: la consola lo pasa al panel y
 * devuelve tal cual lo que contesta (200, 202, 409, 429, 502…), salvo un registro que el
 * panel ya no reconoce: 409 «registro-desconocido», no su 404 (pasarCsr).
 */
export const GET = async ({ request }) => {
	exigirActualizador(request);
	return json(await paraElActualizador());
};

const PEM_CSR =
	/^-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\r?\n?$/;

export const POST = async ({ request }) => {
	exigirActualizador(request);
	const texto = await leerConTope(request, MAX_CSR);
	if (texto === null) return json({ resultado: 'demasiado-grande' }, { status: 413 });
	let b: unknown;
	try {
		b = JSON.parse(texto);
	} catch {
		b = null;
	}
	const { csr, error } = (b ?? {}) as { csr?: unknown; error?: unknown };
	if (typeof csr !== 'string' || !PEM_CSR.test(csr.trim() + '\n'))
		return json({ resultado: 'csr-invalido' }, { status: 400 });
	/* Opcional: el actualizador no pudo poner en el nodo el certificado anterior. */
	if (error !== undefined && typeof error !== 'string')
		return json({ resultado: 'error-invalido' }, { status: 400 });
	const r = await pasarCsr(csr, error);
	return json(r.body, { status: r.status });
};

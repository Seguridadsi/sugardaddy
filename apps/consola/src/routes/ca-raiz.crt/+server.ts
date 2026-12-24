// SPDX-License-Identifier: AGPL-3.0-only
import { error } from '@sveltejs/kit';
import { readFileSync } from 'node:fs';
import { env } from '#lib/server/entorno.ts';

/*
 * La raíz de la CA del nodo que usa hoy el HTTPS de la consola, para
 * instalarla como raíz de confianza en los equipos que entran a la consola. Va
 * sin sesión: es pública (un certificado, sin clave), hace falta justo antes de
 * poder entrar sin avisos y en el appliance no hay shell para sacar
 * ca-raiz.crt de la máquina. Quien la descarga compara su huella con la que
 * dio el instalador o la pantalla.
 *
 * El riesgo de instalarla (docs/diseno/ca-nodo.md): con la CA propia, la raíz
 * solo vale para la dirección de la consola, así que quien se haga con el nodo
 * solo puede suplantar a la consola. En un nodo instalado antes, es la de
 * Caddy, sin límite de nombres, hasta que el administrador pasa a la propia
 * desde Settings → Console certificate.
 */
export const GET = () => {
	if (env.TLS_MODO === 'ficheros')
		error(
			404,
			'This console uses a certificate from your organization: there is no root to install.'
		);
	let pem = '';
	try {
		pem = readFileSync(env.CA_RAIZ ?? '', 'utf8');
	} catch {
		/* se dice abajo */
	}
	const raiz = pem.match(/-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/);
	if (!raiz) error(503, 'The CA root is not ready yet. Try again in a few minutes.');
	return new Response(`${raiz[0]}\n`, {
		headers: {
			'content-type': 'application/x-x509-ca-cert',
			'content-disposition': 'attachment; filename="ca-raiz.crt"',
			'cache-control': 'no-store'
		}
	});
};

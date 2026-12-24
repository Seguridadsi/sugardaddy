// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La lista de revocación (docs/diseno/revocacion.md): lo que SeguridadSI retira antes de que
 * caduque. Va en la versión firmada (`revocados`), con la clave de publicación, que no vive en
 * Azure: un panel tomado no puede quitar nada de ella. Son huellas sha256 en hex; cada
 * verificador mira la huella de lo que verifica:
 *
 *   - un certificado de delegación (MSP, partner, registro): huellaTexto (transparencia.ts) del texto
 *     `delegacion` tal como lo firmó SeguridadSI;
 *   - una clave pública (del panel, de un nodo): huellaTexto del texto base64 de la clave.
 *
 * `partnersRetirados` es el nombre de antes (0.32.1, solo partner): se sigue leyendo, unido,
 * para que una versión firmada antes no devuelva la vida a un certificado retirado.
 * Gemela de Revocados en sensor/internal/actualizador/release.go.
 */
import type { LicenciaFirmada } from './licencia.ts';
import { huellaTexto } from './transparencia.ts';

/*
 * Tope de la lista: cada huella mide unos 67 bytes, así que 256 son unos 17 KB de los 90 KB de
 * MAX_VERSION_NODOS (instalador.ts). Un certificado solo hace falta en la lista hasta que caduca
 * (400 días como mucho): pasado el tope, se quitan los ya caducados. Pasarse para la firma:
 * recortar en silencio haría que algo revocado volviera a valer.
 */
export const MAX_REVOCADOS = 256;

const huellas = (x: unknown): string[] =>
	Array.isArray(x)
		? x.filter((h): h is string => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h))
		: [];

/* Las huellas revocadas de una versión (ya verificada), con las del nombre de antes. */
export function leerRevocados(release: unknown): string[] {
	const r = (release ?? {}) as { revocados?: unknown; partnersRetirados?: unknown };
	return [...new Set([...huellas(r.revocados), ...huellas(r.partnersRetirados)])].sort();
}

/*
 * La lista que lleva una versión nueva (herramientas/publicacion.ts firmar). Sin fichero se
 * hereda la de la versión anterior: si se cayera al publicar, lo revocado volvería a valer. Con
 * fichero (un JSON con la lista de huellas, el que descarga el panel en /revocations), esa
 * lista entera, y una huella mal formada para la firma en vez de saltarse en silencio.
 */
export function revocadosParaFirmar(
	fichero: string | undefined,
	anterior: unknown
): { ok: true; lista: string[]; heredada: boolean } | { ok: false; motivo: string } {
	const demasiados = {
		ok: false as const,
		motivo: `more than ${MAX_REVOCADOS} revoked entries: take out the certificates that have already expired`
	};
	if (fichero === undefined) {
		const lista = leerRevocados(anterior);
		return lista.length > MAX_REVOCADOS ? demasiados : { ok: true, lista, heredada: true };
	}
	let x: unknown;
	try {
		x = JSON.parse(fichero);
	} catch {
		return { ok: false, motivo: 'the revocation list is not JSON' };
	}
	if (!Array.isArray(x)) return { ok: false, motivo: 'the revocation list must be a JSON array' };
	const lista = huellas(x);
	if (lista.length !== x.length)
		return { ok: false, motivo: 'every revoked entry must be a sha256 in lowercase hex' };
	const unicas = [...new Set(lista)].sort();
	if (unicas.length > MAX_REVOCADOS) return demasiados;
	return { ok: true, lista: unicas, heredada: false };
}

/*
 * Si el certificado de MSP o de registro que firma una licencia está en la lista: SeguridadSI lo
 * ha retirado antes de que caduque, y la licencia deja de cubrir nada (candado.ts de la consola).
 */
export function delegacionRevocada(lic: LicenciaFirmada, revocados: readonly string[]): boolean {
	return !!lic.delegacion && revocados.includes(huellaTexto(lic.delegacion.delegacion));
}

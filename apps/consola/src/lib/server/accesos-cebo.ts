// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las claves de ${sd.accesos}: con ellas el sensor comprueba, por la trampa de
 * destino que le pregunta, que un acceso cebo (Tmp- de las migas, engk_/dpl_/vlt_
 * del portal de agentes, el acceso de un fichero cebo) salió de verdad de una
 * trampa de este nodo (sensor/internal/accesos; acceso_cebo.go en las trampas). Sin ellas, cualquiera que lea el código
 * público podría fabricar uno con la forma buena y disparar un evento crítico.
 *
 * Son las claves de marca (marcaDeTrampa) de las trampas que reparten accesos:
 * las de contenedor que nombran a las demás (${sd.migas}), el portal de agentes
 * y los ficheros cebo que los llevan en sus pasos. No entran en el contenedor de
 * la trampa de destino (con ellas se fabrican); la del nodo no sale de la consola.
 *
 * Puro: la base de datos la mira accesos-cebo-nodo.ts.
 */
import type { Honeycosa } from '@sugardaddy/contrato';

/* Las claves que caben (la misma cota que el sensor, maxAccesos en despliegue.go). */
export const MAX_ACCESOS = 32;

/* El módulo que reparte credenciales engk_/dpl_/vlt_ (H126). */
const PORTAL_AGENTES = 'portal-agentes';

/* Los huecos de los pasos de un fichero cebo que llevan un acceso para otra trampa. */
const HUECOS_DE_ACCESO = /\$sd\.(acceso|migas)\b|\bSD_(ACCESO|MIGAS)\b|\$\{(acceso|migas)\}/;

/* Si las trampas de ese módulo reparten accesos cebo que otras aceptan. */
export function esEmisorDeAccesos(h: Honeycosa): boolean {
	if (h.id === PORTAL_AGENTES) return true;
	const texto = JSON.stringify(h);
	return texto.includes('${sd.migas}') || HUECOS_DE_ACCESO.test(texto);
}

/*
 * El texto de ${sd.accesos}: las claves, sin repetir, en el orden dado (las del
 * mismo sensor primero) y con tope. Vacío si no hay ninguna.
 */
export function textoAccesos(claves: readonly (string | undefined)[]): string {
	const vistas: string[] = [];
	for (const k of claves) {
		if (!k || !/^[0-9a-f]{64}$/.test(k) || vistas.includes(k)) continue;
		vistas.push(k);
		if (vistas.length >= MAX_ACCESOS) break;
	}
	return vistas.join(',');
}

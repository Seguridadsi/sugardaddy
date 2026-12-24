// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Trampas cuyo perfil reproduce la huella de red de un producto de un fabricante
 * (puerto, rutas, cabeceras, título como texto; nunca logos ni diseño). Puestas de
 * cara a internet, los escáneres cuentan «instancias de ese producto» que no lo
 * son: lo que más puede molestar al fabricante (revisión legal 2026-11-25, §1.2).
 * La consola avisa y deja hacerlo. Una prueba mantiene la lista igual que las
 * fichas que dicen «not affiliated».
 */
import type { Entorno } from './entorno.ts';

export const MODULOS_CON_MARCA = [
	'agente-hermes',
	'bmc',
	'camara-ip',
	'consola-copias',
	'hipervisor',
	'nas',
	'pasarela-openclaw',
	'plc-s7',
	'sap',
	'wsus'
] as const;

export function avisoMarcaExpuesta(
	modulo: string,
	entorno: Entorno | null | undefined
): { codigo: string; texto: string; remedio: string | null } | null {
	if (entorno !== 'perimetro-web' || !(MODULOS_CON_MARCA as readonly string[]).includes(modulo))
		return null;
	return {
		codigo: 'marca.expuesta-internet',
		texto:
			"This honeypot copies the network fingerprint of a vendor's product. Facing the internet, scanners such as Shodan will list it as a real instance of that product, which can bother the vendor.",
		remedio:
			'You can keep it. The generic profile (where the honeypot has one) or placing it inside your network avoids it.'
	};
}

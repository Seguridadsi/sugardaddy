// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las clases de la infraestructura del atacante (server/infraestructura-atacante.ts)
 * y su nombre en pantalla. Aparte para que lo use también la ficha, en el navegador.
 */
export type ClaseInfra =
	'credencial' | 'endpoint' | 'proxy' | 'webhook' | 'callback' | 'destino' | 'oast' | 'ejecucion';

export const NOMBRE_CLASE_INFRA: Record<ClaseInfra, string> = {
	credencial: 'Key or token',
	endpoint: 'Endpoint',
	proxy: 'Proxy',
	webhook: 'Webhook',
	callback: 'Callback',
	destino: 'Outbound target',
	oast: 'Out-of-band (OAST) domain',
	ejecucion: 'Bait tool run from'
};

/* Una fila de la ficha: agrupada por clase y valor (infraestructuraDe). */
export type InfraVista = {
	clase: ClaseInfra;
	valor: string;
	host: string | null;
	campos: string[];
	eventos: number;
	primera: string;
	ultima: string;
	/* Solo las claves: en cuántas IP más se ha visto la misma (por su huella). */
	otrasIps: number;
};

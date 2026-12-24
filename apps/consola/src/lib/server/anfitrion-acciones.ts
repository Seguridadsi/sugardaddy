// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las acciones de la auditoría de la máquina del nodo (anfitrion.ts). Aparte y sin
 * imports: salidas/auditoria.ts las necesita para la clase integridad.anfitrion y no
 * puede cargar anfitrion.ts (que arrastra media consola) sin un ciclo.
 */
export const PREFIJO_CAMBIO = 'host change: ';
export const PREFIJO_CORTAFUEGOS = 'host firewall ';

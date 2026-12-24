// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Qué trampas se tienen con cada plan: la ÚNICA fuente de verdad. Cambiar qué
 * entra con el registro es tocar MODULOS_REGISTRO aquí y nada más: de aquí lee la
 * consola (modulos-gratis.ts), la web y el panel (landing.ts, registro.ts), las
 * herramientas (es-de-pago.ts, emitir-certificado-registro.ts) y el generador de
 * Community (construir-community.sh). Sin dependencias, para que lo pueda leer
 * Node sin compilar nada.
 *
 * - Community sin registro: MODULOS_GRATIS, abierta y sin candado.
 * - Community con registro confirmado: además MODULOS_REGISTRO. Son trampas
 *   cerradas con candado real: su binario no arranca sin una licencia firmada
 *   (docs/diseno/registro-community.md).
 * - Cloud: todo el catálogo. Las de registro también van en su licencia.
 */
/*
 * Las de código libre (AGPL) y sin registro. api-ia (H77) entra el 2026-11-28 por
 * decisión de Kino: una trampa de IA en la edición gratis, para la comunidad de
 * seguridad de IA (docs/negocio/difusion.md).
 */
export const MODULOS_GRATIS: ReadonlySet<string> = new Set(['cowrie', 'api-ia']);

export const MODULOS_REGISTRO: ReadonlySet<string> = new Set([
	'smb',
	'rdp',
	'redis',
	'login-web',
	'dns-ntp',
	'impresora',
	'retencion-ssh',
	'retencion-web'
]);

/* Lleva candado de licencia: todo lo que no es gratis, también lo de registro. */
export const esDePago = (moduloId: string) => !MODULOS_GRATIS.has(moduloId);

/* Se activa gratis con el registro en Community. */
export const esDeRegistro = (moduloId: string) => MODULOS_REGISTRO.has(moduloId);

/*
 * Las fuentes de IOC (docs/diseno/respuesta-ioc-externo.md, fase 5): que el cliente
 * mande indicadores desde su SIEM, su SOC o un agente y actúen los conectores de
 * Respuesta. No es una trampa, pero va en la licencia como un módulo de pago más:
 * Kino lo autoriza por cliente en el panel. Un cliente solo del plan «Respuesta»
 * lleva este módulo y ninguna trampa; Cloud lo lleva con el catálogo entero.
 */
export const MODULO_FUENTES_IOC = 'fuentes-ioc';

/*
 * Validation (simulación de adversarios, docs/diseno/simulacion-adversarios.md): revisar
 * con evidencias si las defensas del cliente ven lo que deben. Tampoco es una trampa:
 * va en la licencia como un módulo de pago más y solo existe en Cloud.
 */
export const MODULO_SIMULACION = 'simulacion';

/* Los módulos de la licencia que no son una trampa: «todas» necesita alguna trampa además. */
export const MODULOS_SIN_TRAMPA: readonly string[] = [MODULO_FUENTES_IOC, MODULO_SIMULACION];

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Compatibilidad entre la consola y sus agentes (sensores): lo que la API dice de versiones.
 *
 *  - PROTOCOLO_SENSOR: el número del protocolo agente-consola (plan, eventos, latido). Sube
 *    cuando un agente de antes dejaría de entenderse con esta consola (un cambio que no es
 *    aditivo); un cambio aditivo no lo toca. Es independiente del contrato de eventos
 *    (VERSION_CONTRATO_V1), que versiona lo que se entrega fuera.
 *  - VERSION_MINIMA_AGENTE: la versión más antigua que esta consola da por buena. Es la misma
 *    que exige el instalador (SD_VERSION_MINIMA de despliegue/nodo/etapa1.sh): lo vigila
 *    compatibilidad.spec.ts. Se informa (meets_minimum, cabeceras del plan) y la lista de
 *    Sensors avisa de un agente por debajo (avisoDeVersion); rechazar altas por versión está
 *    por decidir (es de Kino).
 */
import { compararVersiones } from '@sugardaddy/canal';

export const PROTOCOLO_SENSOR = 1;
export const VERSION_MINIMA_AGENTE = '0.33.28';

/* true si el agente no es anterior a la mínima; null si no se sabe (sin versión, dev…). */
export function cumpleMinimo(agente: string | null | undefined): boolean | null {
	if (!agente) return null;
	try {
		return compararVersiones(agente, VERSION_MINIMA_AGENTE) >= 0;
	} catch {
		return null;
	}
}

/*
 * El aviso de la lista de Sensors para un agente por debajo de la mínima: solo informa, el sensor
 * sigue funcionando y enviando. null si cumple, si no se sabe o si el sensor está retirado.
 */
export function avisoDeVersion(
	agente: string | null | undefined,
	retirado = false
): { titulo: string; detalle: string } | null {
	if (retirado || cumpleMinimo(agente) !== false) return null;
	return {
		titulo: `agent v${agente} is below the minimum supported version (v${VERSION_MINIMA_AGENTE})`,
		detalle: `This sensor keeps working and sending events, but this console no longer tests against agents older than v${VERSION_MINIMA_AGENTE}, so some features may be unavailable. Update it to v${VERSION_MINIMA_AGENTE} or later.`
	};
}

/*
 * Lo que el propio agente dice de si encaja con esta consola: el hecho sensor.compatibilidad
 * (valor false y un motivo) que manda cuando la consola le dijo, por las cabeceras del plan,
 * una versión mínima o un protocolo que no cumple. Solo aparece cuando hay un problema. Los
 * códigos son los del sensor (sensor/internal/consola/compatibilidad.go). Se enseña en la
 * ficha del sensor (Sensors); no rechaza nada. null si no dijo nada, si dice que encaja o si
 * el sensor está retirado.
 */
export const HECHO_COMPATIBILIDAD = 'sensor.compatibilidad';

const MOTIVOS_COMPATIBILIDAD: Record<string, { titulo: string; detalle: string }> = {
	'compat.below-minimum': {
		titulo: `the agent reports it is below the minimum version this console supports (v${VERSION_MINIMA_AGENTE})`,
		detalle: `The sensor itself compared its version with the minimum this console announced. It keeps working and sending events, but some features may be unavailable. Update it to v${VERSION_MINIMA_AGENTE} or later.`
	},
	'compat.protocol-differs': {
		titulo: 'the agent reports it speaks a different protocol than this console',
		detalle:
			'The sensor compared its protocol with the one this console announced and they differ. It keeps working as far as the two still understand each other, but some features may be unavailable. Update the sensor and the console to matching versions.'
	}
};

export function avisoDeCompatibilidad(
	hecho: { valor?: unknown; motivo?: string } | null | undefined,
	retirado = false
): { motivo: string; titulo: string; detalle: string } | null {
	if (retirado || !hecho || hecho.valor !== false) return null;
	const motivo = hecho.motivo ?? 'compat.desconocido';
	const m = MOTIVOS_COMPATIBILIDAD[motivo] ?? {
		titulo: 'the agent reports it may not be compatible with this console',
		detalle:
			'The sensor reported a compatibility problem this console does not recognise. It keeps working and sending events. Update the sensor and the console to matching versions.'
	};
	return { motivo, ...m };
}

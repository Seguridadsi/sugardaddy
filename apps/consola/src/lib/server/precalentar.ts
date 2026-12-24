// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Al arrancar (tras cada actualización), los cálculos caros de las pantallas se
 * hacen de uno en uno antes de que entre nadie. Medido en un nodo de 2 CPU con
 * 61 trampas: la primera vuelta por Inicio, Passwords, Compliance, Settings y
 * Alerts pedía todos a la vez y cada pantalla tardaba 15–30 s; ya calculados,
 * 0,2 s.
 *
 * Los módulos se importan aquí para que sus cálculos estén registrados.
 */
import { precalentar } from './calculo-en-fondo';
import './consultas';
import './agentes-vistos';
import './credenciales';
import './espacio';
import { evidenciaDe, periodoDias } from './cumplimiento-datos';

export function precalentarPantallas() {
	/* El periodo que abre Compliance sin elegir otro. */
	evidenciaDe(periodoDias(null));
	return precalentar().catch((e) => console.error('[precalentar]', e));
}

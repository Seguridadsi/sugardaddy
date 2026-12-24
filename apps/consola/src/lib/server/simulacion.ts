// SPDX-License-Identifier: AGPL-3.0-only
/* La simulación de adversarios es de Cloud (docs/diseno/simulador.md): aquí no hay ejercicios. */
export async function motivoSimulacion(): Promise<string | null> {
	return 'Adversary simulation comes with Sugardaddy Cloud.';
}

export async function simulacionDelPlan(
	_sensor: string,
	_enPlan: ReadonlySet<string>,
	_claveHash?: string
): Promise<undefined> {
	return undefined;
}

export async function vigilarSimulacion(_sensor: string, _capacidades: unknown): Promise<void> {}

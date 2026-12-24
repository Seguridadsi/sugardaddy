// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Colocar trampas en SharePoint y OneDrive (D3) o por Intune es de Cloud. En esta edición no
 * hay conexión de Microsoft 365 ni de Intune, ni nada que colocar, retirar o vigilar por un
 * conector.
 */
export type VistaConexion = {
	tenant: string;
	aplicacion: string;
	estado: 'activa' | 'fallo' | 'sin-probar';
	error: string | null;
	comprobada: string | null;
	conSecreto: boolean;
};
export type ResultadoPruebaConexion =
	| { ok: true; avisos: string[]; carpeta?: { web: string } }
	| { ok: false; error: string; avisos: string[] };
export type VistaConexionIntune = VistaConexion & { limpiezaDias: number };
export type ResultadoPruebaIntune =
	| { ok: true; avisos: string[]; grupo?: { id: string; nombre: string } }
	| { ok: false; error: string; avisos: string[] };

const NO_ESTA = 'Not available in this edition.';

export async function conexionDeDestino(
	_destino: string
): Promise<{ conexion: VistaConexion | null } | null> {
	return null;
}
export async function guardarConexion(
	_quien: string,
	_destino: string,
	_f: FormData
): Promise<{ ok: true } | { ok: false; error: string }> {
	return { ok: false, error: NO_ESTA };
}
export async function quitarConexion(_quien: string, _destino: string): Promise<void> {}
export async function probarConexion(
	_quien: string,
	_destino: string,
	_carpeta?: string
): Promise<ResultadoPruebaConexion> {
	return { ok: false, error: NO_ESTA, avisos: [] };
}
export async function conexionIntuneDeDestino(
	_destino: string
): Promise<{ conexion: VistaConexionIntune | null } | null> {
	return null;
}
export async function guardarConexionIntune(
	_quien: string,
	_destino: string,
	_f: FormData
): Promise<{ ok: true } | { ok: false; error: string }> {
	return { ok: false, error: NO_ESTA };
}
export async function quitarConexionIntune(_quien: string, _destino: string): Promise<void> {}
export async function probarConexionIntune(
	_quien: string,
	_destino: string,
	_grupo?: string
): Promise<ResultadoPruebaIntune> {
	return { ok: false, error: NO_ESTA, avisos: [] };
}
/* La lectura de Sentinel (simulación de adversarios) tampoco. */
export type VistaConexionSentinel = VistaConexion & { espacio: string; espacioId: string | null };
export type ResultadoPruebaSentinel =
	| { ok: true; avisos: string[]; espacioId: string }
	| { ok: false; error: string; avisos: string[] };
export async function conexionSentinelDeDestino(
	_destino: string
): Promise<{ conexion: VistaConexionSentinel | null } | null> {
	return null;
}
export async function guardarConexionSentinel(
	_quien: string,
	_destino: string,
	_f: FormData
): Promise<{ ok: true } | { ok: false; error: string }> {
	return { ok: false, error: NO_ESTA };
}
export async function quitarConexionSentinel(_quien: string, _destino: string): Promise<void> {}
export async function probarConexionSentinel(
	_quien: string,
	_destino: string
): Promise<ResultadoPruebaSentinel> {
	return { ok: false, error: NO_ESTA, avisos: [] };
}
export async function colocarPorConector(
	_id: string
): Promise<'colocada' | 'fallo' | 'nada' | 'ocupada'> {
	return 'nada';
}
export async function retirarPorConector(
	_id: string,
	_quien: string
): Promise<'retirada' | 'cambiada' | 'limpiando' | 'fallo' | 'nada' | 'ocupada'> {
	return 'nada';
}
export async function vigilarConectores(): Promise<void> {}

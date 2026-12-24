// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Poner un borrador ya validado por el alta normal, pieza a pieza. Lo usan
 * aprobar una petición (peticiones.ts, con el administrador como quien la
 * hace) y desplegar sin aprobación (desplegar.ts, con el token): un solo
 * camino, el mismo que el formulario de Honeypots (alta-consola.ts).
 */
import type { PiezaPeticion, ResultadoPieza } from '../db/schema';
import { altaDeConsola, moduloParaAlta } from '../alta-consola';
import type { PiezaBorrador } from './guiado';

/* Solo lo que entiende el alta: ni nombres de pantalla, ni puertos, ni avisos. */
export const paraAlta = (piezas: PiezaBorrador[]): PiezaPeticion[] =>
	piezas.map((p) => ({
		modulo: p.modulo,
		destino: p.destino,
		id: p.id,
		nombre: p.nombre,
		...(p.via ? { via: p.via } : {}),
		escucha: p.escucha,
		valores: p.valores
	}));

/*
 * Cada alta es su transacción (darDeAlta bloquea su destino): si una falla
 * después de validar (otra alta le ganó el puerto, por ejemplo), las demás ya
 * están puestas. El resultado lo dice por trampa.
 */
export async function aplicarPiezas(
	quien: string,
	piezas: PiezaPeticion[]
): Promise<ResultadoPieza[]> {
	const resultado: ResultadoPieza[] = [];
	for (const p of piezas) {
		const m = await moduloParaAlta(p.modulo);
		if (!m.ok) {
			resultado.push({ id: p.id, resultado: 'fallida', errores: [m.error] });
			continue;
		}
		/* El alta de siempre (crearTrampa lo audita con quien). */
		const r = await altaDeConsola(quien, m.h, p);
		resultado.push(
			typeof r === 'string'
				? { id: p.id, resultado: r }
				: {
						id: p.id,
						resultado: 'fallida',
						errores: [...r.errores, ...r.motivos.map((x) => x.texto)]
					}
		);
	}
	return resultado;
}

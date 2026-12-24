// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las reglas de quienEs llevan número (REGLAS_QUIEN): al subirlo, cada consola vuelve a
 * mirar sus últimos eventos con las reglas nuevas. Si esta prueba falla es que cambiaron:
 * sube REGLAS_QUIEN en reclasificar-quien.ts y pon aquí la huella que dice el fallo.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, it, vi } from 'vitest';

vi.mock('./db', () => ({ db: {}, schema: {} }));
vi.mock('./agentes-vistos', () => ({ DIAS_AGENTES: 30 }));
const { REGLAS_QUIEN } = await import('./reclasificar-quien');

const FICHEROS = [
	'quien-es.ts',
	'quien-es-agentes.ts',
	'quien-es-huellas.ts',
	'quien-es-firmas-td.json'
];

it('si cambian las reglas de quienEs, se sube REGLAS_QUIEN', () => {
	const h = createHash('sha256');
	/* Sin la cabecera SPDX que pone el generador de Community: la huella es la misma en las dos. */
	for (const f of FICHEROS)
		h.update(
			readFileSync(`src/lib/${f}`, 'utf8').replace(/^\/\/ SPDX-License-Identifier: .*\n/, '')
		);
	expect({ reglas: REGLAS_QUIEN, huella: h.digest('hex').slice(0, 16) }).toEqual({
		reglas: 4,
		huella: '4677b9ff0f4aa479'
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El triaje de un evento: PUT lo pone (o lo cambia), DELETE lo quita. Alcance
 * «write» (lib/server/api/escritura.ts). Es la marca del operador; no cambia
 * la detección.
 */
import { ErrorPeticion, servirEscritura } from '#lib/server/api/http.ts';
import { TRIAJE_API, type TriajeApi } from '#lib/server/api/escritura.ts';

export const PUT = (event) =>
	servirEscritura(event, ['status', 'note'], (c) => {
		if (!(TRIAJE_API as readonly string[]).includes(c.status ?? ''))
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				`status must be one of ${TRIAJE_API.join(', ')}.`
			);
		return {
			accion: 'set_triage',
			evento: event.params.id,
			estado: c.status as TriajeApi,
			nota: c.note
		};
	});

export const DELETE = (event) =>
	servirEscritura(event, [], () => ({ accion: 'clear_triage', evento: event.params.id }));

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El catálogo con su ficha y si este nodo puede desplegar cada trampa
 * (lib/server/api/investigar.ts). ?type=service|file|token|identity&available_only=true
 */
import { ErrorPeticion, servir } from '#lib/server/api/http.ts';
import { listaCatalogo } from '#lib/server/api/investigar.ts';

const TIPO = {
	service: 'contenedor',
	file: 'fichero',
	token: 'token',
	identity: 'identidad'
} as const;

export const GET = (event) =>
	servir(event, () => {
		const q = event.url.searchParams;
		const tipo = q.get('type');
		if (tipo !== null && !(tipo in TIPO))
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				'type must be service, file, token or identity.'
			);
		const solo = q.get('available_only');
		if (solo !== null && solo !== 'true' && solo !== 'false')
			throw new ErrorPeticion(
				400,
				'invalid_parameter',
				'available_only must be "true" or "false".'
			);
		return listaCatalogo({
			type: tipo ? TIPO[tipo as keyof typeof TIPO] : undefined,
			availableOnly: solo === 'true'
		});
	});

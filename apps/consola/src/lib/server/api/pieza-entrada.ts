// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La forma de una trampa que pide un agente (MCP y REST): una sola definición
 * para las dos puertas, para que no se separen.
 */
import { z } from 'zod';
import { MAX_VALOR } from './guiado';

/* Lo que se guarda de una pieza pedida: lo justo para un alta, con topes. */
export const ID_CORTO = z.string().min(1).max(100);
export const PIEZA = z.object({
	module: z.string().min(1).max(64).describe('Module id from propose_artifact.'),
	target_id: ID_CORTO.optional().describe('Target id (the machine). Give this or sensor_id.'),
	sensor_id: ID_CORTO.optional().describe('Sensor id; its target is used. Give this or target_id.'),
	name: z.string().min(1).max(100).describe('Display name of the new decoy.'),
	id: z
		.string()
		.max(64)
		.optional()
		.describe('Identifier; derived from the name if omitted. Must not exist yet.'),
	method: z
		.string()
		.max(64)
		.optional()
		.describe('Deployment method id; the console chooses if omitted.'),
	listen_address: z
		.string()
		.max(64)
		.optional()
		.describe(
			'Address of the machine to publish on, when the target offers a choice; all if omitted.'
		),
	parameters: z
		.record(z.string().max(64), z.union([z.string().max(MAX_VALOR), z.number(), z.boolean()]))
		.optional()
		.describe(
			"The module's settings; validated against its schema. Omitted ones get the console's suggested values."
		)
});

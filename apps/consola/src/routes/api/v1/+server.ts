// SPDX-License-Identifier: AGPL-3.0-only
/*
 * API pública v1 (lib/server/api). El índice dice qué hay y a nombre de qué
 * token se está preguntando; también sirve para probar un token. Las
 * escrituras solo se enseñan a un token con el alcance «write».
 */
import { ID_ESQUEMA_V1, VERSION_CONTRATO_V1 } from '@sugardaddy/contrato/evento-v1';
import { PROTOCOLO_SENSOR, VERSION_MINIMA_AGENTE } from '#lib/compatibilidad.ts';
import { servir } from '#lib/server/api/http.ts';
import { permitidas } from '#lib/server/api/herramientas.ts';

export const GET = (event) =>
	servir(event, async (ctx) => ({
		token: {
			name: ctx.nombre,
			kind: ctx.tipo === 'servicio' ? 'service_account' : 'personal',
			scopes: ctx.alcance,
			/*
			 * Lo que este token puede usar de verdad: su alcance recortado por su lista y
			 * por la edición, con el mismo cálculo que filtra tools/list del MCP. Cada ruta
			 * de abajo cuenta como su herramienta; download_decoy_steps es solo de REST.
			 */
			allowed_tools: permitidas(ctx)
		},
		resources: [
			'/api/v1/sensors',
			'/api/v1/decoys',
			'/api/v1/placements',
			'/api/v1/events',
			'/api/v1/coverage',
			'/api/v1/stats',
			'/api/v1/ips/{ip}',
			'/api/v1/decoys/{id}',
			'/api/v1/targets',
			'/api/v1/catalog'
		],
		/* Comprobar un borrador de despliegue no escribe nada: vale con «read». */
		validate_deployment: 'POST /api/v1/deployments/validate',
		/* Desplegar sin aprobación: solo un token personal con el alcance «deploy». */
		...(ctx.alcance.includes('deploy') ? { deploy: 'POST /api/v1/deployments' } : {}),
		...(ctx.alcance.includes('write')
			? {
					writes: ['PUT /api/v1/events/{id}/triage', 'DELETE /api/v1/events/{id}/triage']
				}
			: {}),
		/* El contrato de los eventos de /events: docs/event-contract-v1.md. */
		event_contract: { schema: ID_ESQUEMA_V1, version: VERSION_CONTRATO_V1 },
		/* Con qué agentes habla esta consola: el protocolo y la versión más antigua que da por buena. */
		compatibility: {
			sensor_protocol: PROTOCOLO_SENSOR,
			min_agent_version: VERSION_MINIMA_AGENTE
		}
	}));

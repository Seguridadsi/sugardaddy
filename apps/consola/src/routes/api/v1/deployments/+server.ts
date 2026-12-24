// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Desplegar trampas de sensor sin aprobación: POST /api/v1/deployments, alcance
 * «deploy» (lib/server/api/despliegue-rest.ts). Lo mismo que deploy_decoys del MCP.
 */
import { servirDespliegue } from '#lib/server/api/despliegue-rest.ts';

export const POST = (event) => servirDespliegue(event, 'desplegar');

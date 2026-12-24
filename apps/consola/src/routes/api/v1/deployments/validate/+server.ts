// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Comprobar un borrador de despliegue sin escribir nada: POST
 * /api/v1/deployments/validate, alcance «read». Lo mismo que draft_deployment del MCP.
 */
import { servirDespliegue } from '#lib/server/api/despliegue-rest.ts';

export const POST = (event) => servirDespliegue(event, 'validar');

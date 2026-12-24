// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las variables de entorno del servidor. SvelteKit 3 deja $env/dynamic/private
 * solo con lo que se declara en src/env.ts (defineEnvVars), y aquí se leen
 * muchas, algunas desde paquetes/ con el objeto entero (confianzaDelEntorno):
 * una que faltara en la lista quedaría undefined sin avisar. Así que se sigue
 * leyendo process.env, que es lo que daba Kit 2 con adapter-node. En `vite dev`,
 * vite.config.ts carga antes el .env de la app, sin pisar lo que ya haya.
 */
export const env: Record<string, string | undefined> = process.env;

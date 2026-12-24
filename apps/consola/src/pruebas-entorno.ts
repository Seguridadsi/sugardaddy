// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Entorno por defecto de las pruebas (vite.config.ts, `test.setupFiles`): lo que una suite necesita
 * para ejecutarse en cualquier máquina sin que nadie le dé secretos.
 *
 * CLAVE_SECRETOS: varias suites con base (auditoría sellada, sensores remotos, la API de
 * escritura…) cifran o firman con ella. La CI la fija a ceros en el job; en una máquina que no la
 * tiene, cada prueba usa una clave propia y fija, distinta de cualquier real. Solo vale en las
 * pruebas: ningún código de producción importa este fichero, y si la variable ya está puesta (la
 * CI, o quien quiera probar con otra), no se toca.
 */
process.env.CLAVE_SECRETOS ||= '5e'.repeat(32);

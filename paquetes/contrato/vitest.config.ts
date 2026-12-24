// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from 'vitest/config';

/*
 * Varias pruebas recorren el catálogo entero de manifiestos e imágenes: en un
 * ejecutor cargado de la CI pasan de los 5 s por defecto sin que haya fallo
 * (regex-lineal.spec.ts ya lo hizo, 2026-12-05). Un tope holgado para todo el
 * paquete evita ir test a test; una prueba colgada falla igual, a los 30 s.
 */
export default defineConfig({
	test: { testTimeout: 30_000 }
});

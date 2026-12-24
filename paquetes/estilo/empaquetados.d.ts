// SPDX-License-Identifier: AGPL-3.0-only
import type { Plugin } from 'vite';
export function paqueteDe(id: string): { raiz: string; nombre: string } | null;
export function empaquetados(opciones: { salida: string }): Plugin;

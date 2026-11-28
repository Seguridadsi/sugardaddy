import type { Plugin } from 'vite';
export function paqueteDe(id: string): { raiz: string; nombre: string } | null;
export function empaquetados(opciones: { salida: string }): Plugin;

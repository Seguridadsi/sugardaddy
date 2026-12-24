// SPDX-License-Identifier: AGPL-3.0-only
import type { CargaContenedor, Honeycosa } from '@sugardaddy/contrato';
import { honeycosas } from './catalogo';
import { contarTrampasDe } from './consultas';
import { parametrosConTrampa } from './pasos';

/*
 * Lo que una trampa necesita y que el cliente debe saber ANTES de elegir dónde
 * ponerla, no al fallar el alta (fallos 18 y 34 de la prueba global):
 *
 * - ipPropia: alguna de sus vías pide el modo «IP propia» (bloque red: tráfico de
 *   capa 2). Solo lo da un sensor cableado en la VLAN; no existe en una máquina
 *   virtual de nube ni por Wi-Fi.
 * - necesita: los parámetros que apuntan a otra trampa del cliente (x-trampa). Un
 *   cebo sembrado (contraseñas de navegador, cookie de sesión, nombre DNS,
 *   configuración de WireGuard) se hace apuntar a una trampa que ya existe; sin
 *   ella no se puede dar de alta. Con los módulos que valen, para llevar al
 *   cliente a ponerla primero y cuántas tiene ya.
 */
export type RequisitosDeFicha = {
	ipPropia: boolean;
	necesita: {
		parametro: string;
		titulo: string;
		obligatorio: boolean;
		modulos: { id: string; nombre: string; puestas: number }[];
	}[];
};

export async function requisitosDeFicha(h: Honeycosa): Promise<RequisitosDeFicha> {
	const ipPropia = h.vias.some(
		(v) => v.ejecutor === 'contenedor@1' && (v.carga as CargaContenedor).red !== undefined
	);
	const props = h.parametros.properties as Record<string, { title?: string }>;
	const obligatorios = new Set((h.parametros as { required?: string[] }).required ?? []);
	const nombres = new Map(honeycosas().map((x) => [x.id, x.nombre]));
	const necesita = [];
	for (const { parametro, modulos } of parametrosConTrampa(h))
		necesita.push({
			parametro,
			titulo: props[parametro]?.title ?? parametro,
			obligatorio: obligatorios.has(parametro),
			modulos: await Promise.all(
				modulos.flatMap((id) =>
					nombres.has(id)
						? [
								contarTrampasDe(id).then((puestas) => ({
									id,
									nombre: nombres.get(id)!,
									puestas
								}))
							]
						: []
				)
			)
		});
	return { ipPropia, necesita };
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Un valor que escribe el atacante (un usuario de SSH, por ejemplo) como
 * segmento de una ruta con parámetro: codificado. Sin codificar, «/root» o
 * «admin/» hacen que resolve() de SvelteKit lance y la página entera no se
 * sirve, y «a/b», «a?b» o «a#b» cambian adónde lleva el enlace (auditoría C43).
 * SvelteKit lo descodifica al llegar: params.ioc es el valor tal cual.
 */
export const segmentoRuta = (valor: string) => encodeURIComponent(valor);

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La configuración inicial: un recorrido por lo que hay que dejar hecho en una consola
 * recién instalada. Cada paso se hace en su pantalla de siempre; aquí se ve el conjunto,
 * se confirma lo que solo sabe la persona y se deja para más adelante lo que no toca hoy.
 */
import { fail, redirect } from '@sveltejs/kit';
import { leerDominio, sugerirDominio } from '#lib/camuflaje.ts';
import { exigir } from '#lib/server/auth/permisos.ts';
import {
	abrirConfiguracion,
	confirmarPaso,
	omitirPaso,
	terminarConfiguracion
} from '#lib/server/configuracion-inicial.ts';
import { estadoEstadisticas } from '#lib/server/estadisticas-uso.ts';
import { guardarIdentidad, identidad } from '#lib/server/identidad.ts';

export const load = async ({ locals, url }) => {
	const u = exigir(locals, 'ajustes');
	return {
		...(await abrirConfiguracion(u)),
		/* El correo de quien configura: el destino de avisos que se le propone. */
		correo: u.correo,
		dominioSugerido: sugerirDominio(url.hostname),
		/* El aviso de las estadísticas de uso anónimas (solo Community): encendidas o no. */
		estadisticasActivas: (await estadoEstadisticas())?.activo ?? null
	};
};

export const actions = {
	dominio: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const texto = String((await request.formData()).get('dominio') ?? '');
		const dominio = leerDominio(texto);
		if (!dominio)
			return fail(400, {
				paso: 'empresa',
				error: `"${texto.trim()}" is not a domain. Enter it as company.com.`
			});
		await guardarIdentidad(u.correo, { decidido: true, dominio });
		return { paso: 'empresa' };
	},
	confirmar: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const paso = String((await request.formData()).get('paso') ?? '');
		const r = await confirmarPaso(u.correo, paso);
		return r.ok ? { paso } : fail(400, { paso, error: r.error });
	},
	omitir: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const paso = String((await request.formData()).get('paso') ?? '');
		const r = await omitirPaso(u.correo, paso);
		if (!r.ok) return fail(400, { paso, error: r.error });
		/* El dominio tiene su propio «ya contestado»: así tampoco lo vuelve a preguntar la franja. */
		if (paso === 'empresa')
			await guardarIdentidad(u.correo, { decidido: true, dominio: (await identidad()).dominio });
		return { paso };
	},
	terminar: async ({ locals }) => {
		const u = exigir(locals, 'ajustes');
		const r = await terminarConfiguracion(u);
		if (!r.ok) return fail(400, { paso: 'final', error: r.error });
		redirect(303, '/?setup=done');
	}
};

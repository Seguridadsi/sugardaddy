// SPDX-License-Identifier: AGPL-3.0-only
import { fail } from '@sveltejs/kit';
import { tipoDeServicio } from '@sugardaddy/estilo/pictogramas';
import { exigir } from '#lib/server/auth/permisos.ts';
import { catalogoConSuscripcion } from '#lib/server/catalogo.ts';
import { cambiarTrampa, retirarTrampa } from '#lib/server/gestion.ts';
import { trampasConEventos } from '#lib/server/consultas.ts';
import { noSeParaPor, recibeSenalDe } from '#lib/formato.ts';
import { nombresDePlantillas, plantillasDisponibles } from '#lib/server/plantillas.ts';
import { silenciosPorObjeto } from '#lib/server/alcance-ficha.ts';
import { DIAS_RUIDO, ruidoPorTrampa } from '#lib/server/ruido.ts';
import { inventario } from '#lib/server/colocaciones.ts';
import { retirarPorConector } from '#lib/server/conector-ficheros.ts';
import { adondeMover, moverDependientes } from '#lib/server/reapuntar.ts';

/*
 * Las trampas ya puestas. El catálogo para añadir nuevas vive en /decoys/catalog.
 *
 * Cada desplegada lleva la procedencia de su módulo y su tipo de servicio: la
 * lista pone con ellos su icono (iconoTrampa), el logotipo del honeypot en que
 * se basa, el pictograma de su tipo o la abeja. Una desplegada de un módulo que
 * ya no está en el catálogo va sin procedencia, con el pictograma de su tipo si
 * lo tiene; por eso se consulta el catálogo aunque aquí no se liste.
 */
export const load = async ({ url }) => {
	const catalogo = await catalogoConSuscripcion();
	const procedencias = new Map(catalogo.map((m) => [m.id, m.procedencia ?? null]));
	const desplegados = await trampasConEventos();
	/* El grupo de cada una: la plantilla de la que salió; una ya borrada se queda con su id. */
	const nombres: Record<string, string> = desplegados.some((t) => t.plantilla)
		? await nombresDePlantillas()
		: {};
	const grupos = [...new Set(desplegados.flatMap((t) => (t.plantilla ? [t.plantilla] : [])))]
		.map((id) => ({ id, nombre: nombres[id] ?? id }))
		.toSorted((a, b) => a.nombre.localeCompare(b.nombre, 'en'));
	/* Por qué salidas de avisos no sale lo de cada una (lib/alcance.ts). */
	const silencios = (await silenciosPorObjeto()).trampas;
	const pedida = url.searchParams.get('template');
	return {
		/* Las plantillas son de Cloud: en Community no se ofrecen. */
		conPlantillas: plantillasDisponibles(),
		grupos,
		/* ?template: solo las de esa plantilla, si alguna trampa la lleva. */
		plantilla: grupos.some((g) => g.id === pedida) ? pedida : null,
		/* La métrica de ruido (lib/ruido.ts): solo se calcula en su pestaña. */
		ruido:
			url.searchParams.get('tab') === 'noise'
				? { dias: DIAS_RUIDO, trampas: await ruidoPorTrampa() }
				: null,
		/* El inventario de colocaciones (D7): solo en su pestaña. */
		colocaciones: url.searchParams.get('tab') === 'placements' ? await inventario() : null,
		creado: url.searchParams.get('creado'),
		cambiado: url.searchParams.get('cambiado'),
		quitada: url.searchParams.get('quitada'),
		desplegados: desplegados.map((t) => ({
			...t,
			plantillaNombre: t.plantilla ? (nombres[t.plantilla] ?? t.plantilla) : null,
			procedencia: procedencias.get(t.modulo) ?? null,
			pictograma: tipoDeServicio(t.modulo),
			silencios: silencios[t.id] ?? []
		}))
	};
};

export const actions = {
	estado: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const f = await request.formData();
		const r = await cambiarTrampa(u.correo, String(f.get('id')), f.get('activo') === 'si');
		if (r === 'hecho') return { mensaje: 'Done. The sensor applies it on its next check-in.' };
		if (r === 'no-existe') return fail(404, { mensaje: 'That honeypot does not exist.' });
		if (r === 'no-se-para')
			return fail(400, {
				error: 'A manually deployed honeypot cannot be paused. If you no longer want it, remove it.'
			});
		return fail(400, { error: noSeParaPor(r.dependientes) });
	},
	retirar: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const id = String((await request.formData()).get('id'));
		const r = await retirarTrampa(u.correo, id);
		if (r === 'retirada') return { mensaje: 'Honeypot removed. Its events are kept.' };
		if (r === 'retirando-conector') {
			/* La de un conector se quita enseguida; si falla, se reintenta sola. */
			const x = await retirarPorConector(id, u.correo).catch(() => 'fallo');
			return {
				mensaje:
					x === 'retirada'
						? 'Honeypot removed from the tenant. Its events are kept.'
						: 'Sugardaddy is removing it through the tenant connection: its status says how it goes.'
			};
		}
		if (r === 'retirando')
			return {
				mensaje:
					'Now remove it from its target: the removal instructions are under "Steps". When nothing is left, click "I have removed it" there.'
			};
		if (r === 'no-existe') return fail(404, { mensaje: 'That honeypot does not exist.' });
		/* Lo que apunta a ella se puede llevar a otra del mismo tipo y retirarla (reapuntar.ts). */
		return fail(400, {
			error: recibeSenalDe(r.dependientes),
			mover: { id, dependientes: r.dependientes, opciones: await adondeMover(id) }
		});
	},
	/*
	 * Llevar a otra trampa todo lo que apunta a esta (por ejemplo, las credenciales
	 * del RDP expuesto al RDP interno) y retirarla. Lo ya puesto se queda retirando
	 * con sus pasos, y su gemela por poner con los suyos.
	 */
	moverYRetirar: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const f = await request.formData();
		const id = String(f.get('id') ?? '');
		const nuevo = String(f.get('objetivo') ?? '');
		if (!id || !nuevo) return fail(400, { error: 'Choose the honeypot they should point to.' });
		const m = await moverDependientes(u.correo, id, nuevo);
		if (m.fallo) return fail(400, { error: `Could not move ${m.fallo}` });
		const r = await retirarTrampa(u.correo, id);
		const gemelas = m.movidas.filter((x) => x.gemela).length;
		const pasos = gemelas
			? ` ${gemelas === 1 ? 'One was' : `${gemelas} were`} already deployed: deploy the new ${gemelas === 1 ? 'one' : 'ones'} with ${gemelas === 1 ? 'its' : 'their'} steps and take down the old ${gemelas === 1 ? 'one' : 'ones'} with ${gemelas === 1 ? 'its' : 'their'} removal steps.`
			: '';
		if (r === 'retirada')
			return { mensaje: `Moved ${m.movidas.length} and removed the honeypot.${pasos}` };
		if (r === 'retirando' || r === 'retirando-conector')
			return {
				mensaje: `Moved ${m.movidas.length}. Now remove the honeypot from its target: its removal instructions are under "Steps".${pasos}`
			};
		if (r === 'no-existe') return fail(404, { mensaje: 'That honeypot does not exist.' });
		return fail(400, { error: recibeSenalDe(r.dependientes) });
	},
	/* Retirar todas las de una plantilla (retirarVarias). */
	retirarGrupo: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const plantilla = String((await request.formData()).get('plantilla') ?? '');
		if (!plantillasDisponibles())
			return fail(404, { error: 'Templates are included in Sugardaddy Cloud.' });
		const suyas = (await trampasConEventos()).filter(
			(t) => t.plantilla === plantilla && t.colocacion !== 'retirando'
		);
		if (!suyas.length) return fail(404, { error: 'No honeypot from that template is deployed.' });
		return { mensaje: await retirarVarias(u.correo, suyas) };
	},
	/*
	 * Retirar las elegidas en la lista, de una vez: para vaciar un sensor (que no
	 * se puede quitar mientras le quede alguna) ya no hay que repetirlo por cada
	 * una. Por el mismo camino y con el mismo orden que las de una plantilla.
	 */
	retirarElegidas: async ({ request, locals }) => {
		const u = exigir(locals, 'desplegar');
		const ids = new Set((await request.formData()).getAll('id').map(String));
		const suyas = (await trampasConEventos()).filter(
			(t) => ids.has(t.id) && t.colocacion !== 'retirando'
		);
		if (!suyas.length) return fail(404, { error: 'None of the selected honeypots is deployed.' });
		return { mensaje: await retirarVarias(u.correo, suyas) };
	}
};

/*
 * Retira varias, una a una y por el camino de siempre, y dice qué ha pasado
 * con todas en un solo mensaje. Primero las sembradas a mano y después las
 * demás: una credencial que apunta a una trampa de la lista se retira antes que
 * ella. La que no se puede (algo de fuera apunta a ella) se queda, y se dice.
 */
async function retirarVarias(
	quien: string,
	trampas: { id: string; nombre: string; aMano: boolean }[]
): Promise<string> {
	let retiradas = 0;
	let aMano = 0;
	let conector = 0;
	const quedan: string[] = [];
	for (const t of trampas.toSorted((a, b) => Number(b.aMano) - Number(a.aMano))) {
		const r = await retirarTrampa(quien, t.id);
		if (r === 'retirada') retiradas++;
		else if (r === 'retirando-conector') {
			if ((await retirarPorConector(t.id, quien).catch(() => 'fallo')) === 'retirada') retiradas++;
			else conector++;
		} else if (r === 'retirando') aMano++;
		else if (r !== 'no-existe') quedan.push(t.nombre);
	}
	const partes = [
		`${retiradas} ${retiradas === 1 ? 'honeypot' : 'honeypots'} removed. Their events are kept.`,
		...(aMano
			? [
					`${aMano} must now be removed from ${aMano === 1 ? 'its target' : 'their targets'}: the removal instructions are under "Steps" on each one.`
				]
			: []),
		...(conector
			? [
					`${conector} ${conector === 1 ? 'is' : 'are'} being removed through the tenant connection; Sugardaddy retries on its own.`
				]
			: []),
		...(quedan.length
			? [`Not removed because another honeypot points to them: ${quedan.join(', ')}.`]
			: [])
	];
	return partes.join(' ');
}

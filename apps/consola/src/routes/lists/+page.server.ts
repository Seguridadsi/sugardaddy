// SPDX-License-Identifier: AGPL-3.0-only
import { fail } from '@sveltejs/kit';
import { isIP } from 'node:net';
import { exigir } from '#lib/server/auth/permisos.ts';
import { anadirALista, listasDe } from '#lib/server/consultas.ts';
import { normalizarDominio } from '#lib/server/dominios.ts';
import { migrados } from '#lib/server/origenes-comun.ts';
import { fijarTopeListaComun, listaComunEnEspera } from '#lib/server/inteligencia.ts';
import { cambiarUsoTor, listaTor, usoTor } from '#lib/server/tor.ts';
import { USUARIO_EDL, tokenEdl } from '#lib/server/edl-acceso.ts';
import { puede } from '#lib/permisos.ts';
import { definirEdl, estadoEdl } from '#lib/server/edl-definida.ts';

/* Una IP, una red en CIDR o un dominio. Devuelve además el valor ya normalizado
 * (el dominio en minúsculas, sin punto final). null si no es nada de eso. */
function clasificar(valor: string): { clase: 'ip' | 'red' | 'dominio'; valor: string } | null {
	if (isIP(valor)) return { clase: 'ip', valor };
	const partes = valor.split('/');
	const [base, mascara] = partes;
	const bits = isIP(base);
	const n = Number(mascara);
	if (
		partes.length === 2 &&
		bits &&
		/^\d{1,3}$/.test(mascara ?? '') &&
		n >= 8 &&
		n <= (bits === 4 ? 32 : 128)
	)
		return { clase: 'red', valor };
	const dominio = normalizarDominio(valor);
	return dominio ? { clase: 'dominio', valor: dominio } : null;
}

export const load = async ({ url, locals }) => {
	const pedida = url.searchParams.get('lista');
	const lista =
		pedida === 'blanca' ? 'blanca' : pedida === 'tor' ? 'tor' : pedida === 'edl' ? 'edl' : 'negra';
	const tor = await listaTor();
	/*
	 * Con Orígenes conocidos, las IP y redes de la blanca viven allí: las que se
	 * copiaron ya no se enseñan aquí (siguen en la tabla, por si se vuelve a una
	 * consola anterior). En community no hay migración y todo sigue igual.
	 */
	const m = await migrados();
	const pasadas = new Set(m?.listas ?? []);
	/* De doscientas en doscientas: la negra, con la lista común del panel, llega a decenas de miles. */
	const { entradas, cuentas, pagina, paginas } = await listasDe(
		lista === 'blanca' ? 'blanca' : 'negra',
		{ pagina: Number(url.searchParams.get('pagina')), excluir: [...pasadas] }
	);
	return {
		lista,
		ahora: Date.now(),
		origenes: !!m,
		pasadas: pasadas.size,
		entradas: lista === 'tor' || lista === 'edl' ? [] : entradas,
		pagina,
		paginas,
		cuentas: { ...cuentas, tor: tor?.ips.length ?? 0 },
		tor: tor
			? { ips: lista === 'tor' ? tor.ips : [], emitida: tor.emitida, fuente: tor.fuente }
			: null,
		usoTor: await usoTor(),
		/*
		 * Cómo la leen los firewalls: la dirección y la credencial. La credencial
		 * solo para quien gestiona las listas; el resto ve que existe.
		 */
		edl:
			lista === 'edl'
				? {
						ips: `${url.origin}/api/edl/negra`,
						dominios: `${url.origin}/api/edl/dominios`,
						usuario: USUARIO_EDL,
						configurada: !!tokenEdl(),
						/* Sin encenderla, la lista sale vacía: el cliente define esa respuesta (definida.ts). */
						estado: await estadoEdl(),
						token: puede(locals.usuario?.roles ?? [], 'listas') ? tokenEdl() : null
					}
				: null,
		/* Lo de la lista común que espera por el tope diario (docs/diseno/frenos-del-nodo.md). */
		espera: lista === 'negra' ? await listaComunEnEspera() : null
	};
};

export const actions = {
	anadir: async ({ request, locals }) => {
		const u = exigir(locals, 'listas');
		const form = await request.formData();
		const lista = form.get('lista') === 'blanca' ? 'blanca' : 'negra';
		const valor = String(form.get('valor') ?? '').trim();
		const motivo = String(form.get('motivo') ?? '').trim();
		const dias = Number(form.get('dias') ?? 0);

		const c = clasificar(valor);
		if (!c)
			return fail(400, {
				error: 'Enter an IP address, a network in CIDR notation (/8 or smaller), or a domain.',
				valor,
				motivo
			});
		if (!motivo)
			return fail(400, {
				error: 'Give a reason: it is recorded in the audit logs.',
				valor,
				motivo
			});
		/* Una IP o red de confianza es un origen conocido: se da de alta allí. */
		if (lista === 'blanca' && c.clase !== 'dominio' && (await migrados()))
			return fail(400, {
				error: 'Trusted IPs and networks are added under Known sources.',
				aOrigenes: c.valor,
				valor,
				motivo
			});
		const nuevo = await anadirALista(u.correo, {
			valor: c.valor,
			clase: c.clase,
			lista,
			motivo,
			caduca: dias > 0 ? new Date(Date.now() + dias * 86_400_000) : null
		});
		if (!nuevo) return fail(400, { error: 'It is already on the list.', valor, motivo });
		return { anadido: valor };
	},

	edl: async ({ request, locals }) => {
		const u = exigir(locals, 'listas');
		await definirEdl((await request.formData()).get('edl') === 'on', u.correo);
		return { guardadoEdl: true };
	},

	tor: async ({ request, locals }) => {
		const u = exigir(locals, 'listas');
		await cambiarUsoTor(u.correo, { edl: (await request.formData()).get('edl') === 'on' });
		return { guardadoTor: true };
	},

	/*
	 * El tope diario de la lista común (docs/diseno/frenos-del-nodo.md). Solo admin: es un
	 * freno de seguridad, no una entrada más de la lista. Queda en la auditoría.
	 */
	tope: async ({ request, locals }) => {
		const u = exigir(locals, 'ajustes');
		const r = await fijarTopeListaComun(u.correo, (await request.formData()).get('tope'));
		if (r === 'invalido') return fail(400, { errorTope: 'Enter a whole number from 0 to 10,000.' });
		return { guardadoTope: true };
	}
};

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Desplegar sin aprobación (deploy_decoys), con un token de alcance «deploy»
 * (Kino, 2026-11-28). Lo mismo que aprobar una petición, sin la espera: el
 * borrador se valida aquí entero (armarBorrador: el catálogo, la suscripción,
 * la licencia, el sensor, los puertos; solo trampas de sensor, contenedor@1, y
 * sin ajustes x-html ni x-multilinea ni caracteres raros) y cada trampa se
 * pone por el alta normal (aplicar.ts), con el token como quien la hace.
 *
 * Lo que lo acota, porque aquí no mira ninguna persona antes:
 * - solo un token PERSONAL lo lleva, y caduca siempre (tokens.ts); el token
 *   vale lo que valga su creador, mirado en cada petición;
 * - solo AÑADE trampas: no quita, para ni cambia ninguna, ni toca ajustes;
 * - hasta MAX_PIEZAS_BORRADOR trampas por llamada, LIMITE_POR_MINUTO llamadas
 *   por minuto y LIMITE_POR_HORA por hora y token;
 * - cada despliegue va a la auditoría como «API decoys deployed», severidad
 *   alta (auditoria.despliegue-api), que les llega a los administradores por
 *   sus salidas de avisos y SIEM, con el motivo que escribió el agente.
 */
import type { ResultadoPieza } from '../db/schema';
import { auditar } from '../consultas';
import { Freno } from '../auth/freno';
import { aplicarPiezas, paraAlta } from './aplicar';
import { armarBorrador, piezaApi, type PiezaBorrador, type PiezaPedida } from './guiado';
import { MAX_MOTIVO, textoDeAgente } from './peticiones';
import type { ContextoApi } from './tokens';

export const LIMITE_POR_MINUTO = 3;
export const LIMITE_POR_HORA = 20;
export const frenoMinuto = new Freno(LIMITE_POR_MINUTO, 60_000);
export const frenoHora = new Freno(LIMITE_POR_HORA, 3_600_000);
export const olvidarFrenos = () => (frenoMinuto.olvidar(), frenoHora.olvidar());

export type ResultadoDespliegue =
	| { ok: true; piezas: PiezaBorrador[]; resultado: ResultadoPieza[] }
	| { ok: false; error: string; errores?: { item: number; errors: string[] }[] };

export async function desplegarDirecto(
	ctx: ContextoApi,
	datos: { piezas: PiezaPedida[]; motivo: string }
): Promise<ResultadoDespliegue> {
	/* La herramienta solo se ofrece a un token con «deploy»; aquí se vuelve a mirar. */
	if (!ctx.alcance.includes('deploy') || ctx.tipo !== 'personal')
		return { ok: false, error: 'This token cannot deploy: it lacks the deploy scope.' };
	const motivo = textoDeAgente(datos.motivo, MAX_MOTIVO);
	if (!motivo) return { ok: false, error: 'reason: explain why these decoys should be deployed.' };
	if (!frenoMinuto.pasa(ctx.tokenId) || !frenoHora.pasa(ctx.tokenId))
		return {
			ok: false,
			error: `Rate limit reached for deploy_decoys (${LIMITE_POR_MINUTO} calls per minute and ${LIMITE_POR_HORA} per hour per token). Wait and try again.`
		};
	const b = await armarBorrador(datos.piezas);
	if (!b.ok) return { ok: false, error: 'The draft is not valid.', errores: b.errores };
	const piezas = paraAlta(b.piezas);
	const resultado = await aplicarPiezas(ctx.quien, piezas);
	await auditar(ctx.quien, 'API decoys deployed', {
		token: ctx.tokenId,
		tokenNombre: ctx.nombre,
		creador: ctx.creadorCorreo,
		motivo,
		parcial: resultado.some((x) => x.resultado === 'fallida'),
		trampas: piezas.map((p) => ({ id: p.id, modulo: p.modulo, destino: p.destino })),
		resultado
	});
	return { ok: true, piezas: b.piezas, resultado };
}

/* Lo que se cuenta del despliegue, igual por el MCP y por la API REST. */
export function resumenDespliegue(r: { piezas: PiezaBorrador[]; resultado: ResultadoPieza[] }) {
	const mal = r.resultado.filter((x) => x.resultado === 'fallida').length;
	return {
		status: mal ? (mal === r.resultado.length ? 'failed' : 'partial') : 'deployed',
		items: r.piezas.map((p) => {
			const x = r.resultado.find((y) => y.id === p.id);
			return {
				...piezaApi(p),
				result:
					x?.resultado === 'creada'
						? 'deployed'
						: x?.resultado === 'con-pasos'
							? 'needs_manual_steps'
							: 'failed',
				...(x?.errores?.length ? { errors: x.errores } : {})
			};
		}),
		note: 'Follow the decoys with get_decoy or in Honeypots: the sensor starts them on its next sync.'
	};
}

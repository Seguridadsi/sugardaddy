// SPDX-License-Identifier: AGPL-3.0-only
import { PERIODOS_TACTICAS, tacticas, type PeriodoTacticas } from '#lib/server/tacticas.ts';

export const load = async ({ url }) => {
	const pedido = url.searchParams.get('periodo') ?? '';
	const periodo: PeriodoTacticas = pedido in PERIODOS_TACTICAS ? (pedido as PeriodoTacticas) : '7d';
	return { periodo, ...(await tacticas(periodo)) };
};

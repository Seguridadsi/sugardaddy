// SPDX-License-Identifier: AGPL-3.0-only
import { necesitaAtencion } from '#lib/server/atencion.ts';
import { agentesIaDeInicio, DIAS_AGENTES } from '#lib/server/agentes-vistos.ts';
import { etiquetasModulos, geoDe, resumen } from '#lib/server/consultas.ts';
import { costeCorto } from '#lib/server/coste.ts';

export const load = async () => {
	/* Los recuentos del día, del último minuto: con miles de orígenes al día eran 2 s por carga. */
	const r = await resumen({ enFondo: true });
	return {
		...r,
		/* Lo que les costó a los atacantes del día (coste.ts), o null si nada. */
		coste: costeCorto(r.cifras.retenidoMs, r.cifras.bytesEnviados),
		modulos: etiquetasModulos(),
		geos: await geoDe(r.ultimos),
		/* Lo roto o a medias del propio despliegue, en una sola lista. */
		atencion: await necesitaAtencion(),
		/* Los agentes de IA de ataque que han tocado las trampas, con sus cifras. */
		agentes: await agentesIaDeInicio(),
		diasAgentes: DIAS_AGENTES
	};
};

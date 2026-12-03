import { necesitaAtencion } from '$lib/server/atencion';
import { agentesIaDeInicio, DIAS_AGENTES } from '$lib/server/agentes-vistos';
import { etiquetasModulos, geoDe, resumen } from '$lib/server/consultas';

export const load = async () => {
	/* Los recuentos del día, del último minuto: con miles de orígenes al día eran 2 s por carga. */
	const r = await resumen({ enFondo: true });
	return {
		...r,
		modulos: etiquetasModulos(),
		geos: await geoDe(r.ultimos),
		/* Lo roto o a medias del propio despliegue, en una sola lista. */
		atencion: await necesitaAtencion(),
		/* Los agentes de IA de ataque que han tocado las trampas, con sus cifras. */
		agentes: await agentesIaDeInicio(),
		diasAgentes: DIAS_AGENTES
	};
};

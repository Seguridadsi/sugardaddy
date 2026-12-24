// SPDX-License-Identifier: AGPL-3.0-only
import { realpathSync, existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { EJECUTORES_CONECTOR } from './ejecutores-conector';
import { eq } from 'drizzle-orm';
import { join, sep, isAbsolute } from 'node:path';
import {
	leerHoneycosa,
	leerPrueba,
	leerRespuesta,
	traductorDe,
	validarCatalogo
} from '@sugardaddy/contrato';
import type {
	CargaManual,
	Honeycosa,
	IdEjecutor,
	ManifiestoRespuesta,
	ManifiestoPrueba,
	ManifiestoTrampa,
	Resultado,
	Traductor,
	Via
} from '@sugardaddy/contrato';
import { coberturaLicencia, modulosDeRegistro, type Cobertura } from './candado';
import { esDePartner, honeycosasDePartner, partnerAlDia } from './catalogo-partner';
import { db, schema } from './db';
import { esCommunity } from './edicion';
import { MODULOS_GRATIS, esDePago, esDeRegistro } from './modulos-gratis';

/*
 * El catálogo son los manifiestos de modulos/, validados contra el contrato.
 * Un manifiesto que no lo cumple no aparece: mejor un hueco que un módulo roto.
 * Cuando el nodo reciba el catálogo firmado del panel central, esto leerá de ahí.
 * La carpeta se mira en cada lectura, no al cargar el módulo, para que una
 * prueba pueda apuntar SUGARDADDY_MODULOS a un catálogo suyo.
 */
export const raiz = () => process.env.SUGARDADDY_MODULOS ?? join(process.cwd(), '../../modulos');

function cargar<T>(familia: string, fichero: string, leer: (yaml: string) => Resultado<T>) {
	return readdirSync(join(raiz(), familia)).flatMap((id) => {
		let r: Resultado<T>;
		try {
			r = leer(readFileSync(join(raiz(), familia, id, fichero), 'utf8'));
		} catch (e) {
			r = { ok: false, errores: [`cannot be read: ${(e as Error).message}`] };
		}
		if (!r.ok) console.warn(`module ${familia}/${id} discarded`, r);
		return r.ok ? [r.valor] : [];
	});
}

/*
 * Las trampas del catálogo como honeycosas (docs/diseno/modulo-despliegue.md
 * §2.6), escritas en v1 o en v2: cada una validada contra el contrato y,
 * todas juntas, contra el resto del catálogo (validarCatalogo): la que apunta
 * a un módulo que no está, o a un parámetro que ese no tiene, no entra, igual
 * que una inválida.
 */
function leerNuestras(): Honeycosa[] {
	/*
	 * Las familias nuevas son optativas en un catálogo de prueba: sin la
	 * carpeta no hay nada de esa familia. ficheros son los documentos cebo
	 * (H22); nube, las de la tanda de conectores (H28–H31, §7.1 de la ronda).
	 */
	const trampas = cargar<Honeycosa>('trampas', 'trampa.yaml', leerHoneycosa);
	const de = (familia: string) =>
		existsSync(join(raiz(), familia))
			? cargar<Honeycosa>(familia, 'trampa.yaml', leerHoneycosa)
			: [];
	const ficheros = de('ficheros');
	const nube = de('nube');
	const familiaDe = new Map(
		[
			...trampas.map((h) => ['trampas', h] as const),
			...ficheros.map((h) => ['ficheros', h] as const),
			...nube.map((h) => ['nube', h] as const)
		].map(([familia, h]) => [h.id, familia])
	);
	const { validas, errores } = validarCatalogo([...trampas, ...ficheros, ...nube]);
	for (const [id, e] of Object.entries(errores))
		console.warn(`module ${familiaDe.get(id) ?? 'trampas'}/${id} discarded`, {
			ok: false,
			errores: e
		});
	/*
	 * Las del partner de este nodo (docs/diseno/trampas-de-partner.md), ya comprobadas
	 * contra su firma. Las nuestras mandan: una suya con un id nuestro no entra.
	 */
	return validas;
}

/*
 * Leer y validar los ~130 manifiestos cuesta: en KEBAPS (0.33.6) se comía el 60 % de
 * la CPU de la consola, porque se hacía en cada entrega de eventos y en cada plan
 * de sensor. Se guarda lo leído y solo se vuelve a leer si cambia la carpeta o algún
 * manifiesto (su lista y su fecha de modificación), así que una prueba que apunta
 * SUGARDADDY_MODULOS a otro catálogo, o que reescribe uno, lo ve igual que antes.
 * Cada llamada recibe su propia copia: quien la cambie no toca la guardada.
 */
let guardadas: { huella: string; validas: Honeycosa[] } | null = null;

function huellaCatalogo(): string {
	const partes = [raiz()];
	for (const familia of ['trampas', 'ficheros', 'nube']) {
		const dir = join(raiz(), familia);
		let ids: string[];
		try {
			ids = readdirSync(dir).sort();
		} catch {
			partes.push(`${familia}:-`);
			continue;
		}
		for (const id of ids) {
			let m = '-';
			try {
				const st = statSync(join(dir, id, 'trampa.yaml'));
				m = `${st.mtimeMs}:${st.size}`;
			} catch {
				/* sin manifiesto: cargar lo descarta, y la huella lo apunta igual */
			}
			partes.push(`${familia}/${id}:${m}`);
		}
	}
	return partes.join('\n');
}

export function honeycosas(): Honeycosa[] {
	const huella = huellaCatalogo();
	if (guardadas?.huella !== huella) guardadas = { huella, validas: leerNuestras() };
	const validas = structuredClone(guardadas.validas);
	const nuestras = new Set(validas.map((h) => h.id));
	return [...validas, ...honeycosasDePartner().filter((h) => !nuestras.has(h.id))];
}

/*
 * Los bytes de la plantilla de una honeycosa de fichero (su siembra.plantilla,
 * dentro del módulo, p. ej. ficheros/fichero-word/plantilla/documento.docx):
 * lo que acuña la consola con la URL de baliza. null si la honeycosa no es de
 * fichero o no se puede leer la plantilla.
 */
export function plantillaDeFichero(h: Honeycosa): Uint8Array | null {
	const siembra = h.siembra as { clase?: string; plantilla?: string };
	if (siembra.clase !== 'fichero' || typeof siembra.plantilla !== 'string') return null;
	try {
		if (!/^[a-z0-9][a-z0-9-]*$/.test(h.id) || isAbsolute(siembra.plantilla)) return null;
		const modulo = join(realpathSync(join(raiz(), 'ficheros')), h.id);
		const ruta = realpathSync(join(modulo, siembra.plantilla));
		if (!ruta.startsWith(modulo + sep)) return null;
		return new Uint8Array(readFileSync(ruta));
	} catch {
		return null;
	}
}

/* El nombre de cada módulo por id: los motivos del elector lo dicen así, no por su id (§7.4). */
export const nombresModulos = (catalogo: Iterable<Honeycosa>): Record<string, string> =>
	Object.fromEntries([...catalogo].map((h) => [h.id, h.nombre]));

/*
 * Los ejecutores que conoce esta consola (§6.1): las vías que pone desde el alta. Los de
 * conector (graph@1, intune@1) solo en Cloud: la Community deja su lista vacía.
 */
export const EJECUTORES_CONSOLA: IdEjecutor[] = [
	'contenedor@1',
	'manual@1',
	...EJECUTORES_CONECTOR
];

/*
 * Se puede poner desde esta consola: tiene alguna vía que ella sabe poner
 * (en un sensor o con pasos a mano). Dónde vale, lo dice el elector en el alta.
 */
export const desplegable = (h: Honeycosa) =>
	h.vias.some((v) => EJECUTORES_CONSOLA.includes(v.ejecutor));

/*
 * La primera vía contenedor@1 de un módulo, la que elegiría el elector en un
 * sensor: la ficha del catálogo enseña lo que ejecuta.
 */
export const viaContenedor = (h: Honeycosa): Via | undefined =>
	h.vias.find((v) => v.ejecutor === 'contenedor@1');

/*
 * El traductor de los eventos de una trampa de ese módulo: el de su vía
 * (traductorDe) o, si no se sabe la vía (una trampa ya retirada) o no tiene
 * (la fuente es otra trampa), el de la raíz o el de la primera vía que lo
 * tenga. Para un v1 es su «eventos» sin la fuente, como siempre.
 */
export function traductorDeTrampa(h: Honeycosa, via?: string): Traductor | undefined {
	return (
		(via === undefined ? undefined : traductorDe(h, via)) ??
		h.senal.eventos ??
		h.vias.map((v) => traductorDe(h, v.id)).find((t) => t !== undefined)
	);
}

/*
 * El texto de un paso para la ficha y el alta, antes de que haya parámetros
 * ni destino: cada hueco ${…} dice qué irá ahí con las palabras que ve el
 * cliente (el título del parámetro, «la dirección del destino») y no con su
 * nombre interno.
 */
export function textoDeFicha(texto: string, h: Honeycosa): string {
	const props = h.parametros.properties as Record<string, { title?: unknown }>;
	const nombre = (p: string) =>
		`"${Object.hasOwn(props, p) && typeof props[p].title === 'string' ? props[p].title : p}"`;
	return texto
		.replace(/\$\{([^}]*)\}/g, (hueco, x: string) => {
			if (Object.hasOwn(props, x)) return nombre(x);
			if (x === 'baliza_url') return 'the beacon address';
			/* Lo que sale de las trampas del nodo (manual.ts, valoresDeContexto). */
			if (x === 'marca') return 'a marked bait secret';
			if (x === 'acceso') return 'a bait access key';
			if (x === 'migas') return 'the other decoys of your node, as hosts with an access each';
			if (x === 'mundo.equipos') return 'the other decoys of your node, as company hosts';
			if (x === 'mundo.dominio') return 'your company domain';
			const [de, campo, ...mas] = x.split('.');
			if (mas.length) return hueco;
			if (de === 'destino') return campo === 'direccion' ? 'the target address' : 'the target';
			if (de === 'trampa') return 'this honeypot';
			if (campo !== undefined && Object.hasOwn(props, de))
				return campo === 'direccion'
					? `the address of ${nombre(de)}`
					: `"${campo}" of ${nombre(de)}`;
			return hueco;
		})
		.replaceAll('«"', '"')
		.replaceAll('"»', '"')
		.replaceAll('""', '"');
}

/*
 * La ficha con «instalacion», que en v2 es opcional (§2.2): si el módulo no
 * la trae, se deduce de sus vías. Automática si tiene una vía contenedor@1
 * (se pone desde esta consola) y, si tiene alguna manual@1, con los textos de
 * los pasos de la primera (como mucho 20, de 500 caracteres, como en la
 * proyección para v1), con los huecos dichos para el cliente.
 */
export function fichaDe(h: Honeycosa): ManifiestoTrampa['ficha'] {
	if (!h.ficha) return undefined;
	const { instalacion, ...resto } = h.ficha;
	if (instalacion) return { ...resto, instalacion };
	const manual = h.vias.find((v) => v.ejecutor === 'manual@1');
	const pasos = manual
		? (manual.carga as CargaManual).pasos
				.slice(0, 20)
				.map((p) => Array.from(textoDeFicha(p.texto, h)).slice(0, 500).join(''))
		: [];
	return {
		...resto,
		instalacion: { automatica: !!viaContenedor(h), ...(pasos.length ? { manual: pasos } : {}) }
	};
}

/*
 * El catálogo de Respuesta: solo lo que actúa contra el atacante (riesgo
 * contencion). Avisar a personas o a sistemas es de Avisos y SIEM (las
 * salidas): un manifiesto informativo no entra, así que ni se ofrece ni se
 * ejecuta (y el motor no tiene camino para él).
 */
/* Las pruebas de la simulación de adversarios (modulos/pruebas, docs/diseno/simulador.md). */
export const pruebasDelCatalogo = (): ManifiestoPrueba[] =>
	existsSync(join(raiz(), 'pruebas'))
		? cargar<ManifiestoPrueba>('pruebas', 'simulacion.yaml', leerPrueba)
		: [];

export const catalogoRespuestas = () =>
	cargar<ManifiestoRespuesta>('respuestas', 'respuesta.yaml', leerRespuesta).filter((m) => {
		if (m.riesgo === 'contencion') return true;
		console.warn(
			`module respuestas/${m.id} discarded: it is informational and that goes through Alerts & SIEM`
		);
		return false;
	});

/*
 * Las trampas GRATIS (y, con ellas, qué es de pago) viven en modulos-gratis.ts,
 * un fichero sin dependencias que es la ÚNICA fuente de verdad: así la leen tanto
 * la consola como herramientas/es-de-pago.ts (que usa publicar-trampa.sh para no
 * publicar una trampa de pago sin candado). Se reexporta para no cambiar a quien
 * ya lo importa desde aquí (p. ej. sensor.ts).
 */
export { MODULOS_GRATIS, esDePago, esDeRegistro };

/*
 * Módulos que este cliente tiene autorizados. Llegan firmados del panel en
 * cada latido; sin panel, o antes del primer latido, ninguno —salvo en la
 * edición community, que no tiene panel y autoriza las trampas gratis, lo
 * único que se puede desplegar sin licencia.
 */
export const MODULOS_DE_SERIE: string[] = [];

export async function autorizados(): Promise<string[]> {
	/* Las del partner de este nodo valen para todas sus empresas: las autoriza su firma. */
	const dePartner = ((await partnerAlDia())?.modulos ?? []).map((h) => h.id);
	const [f] = await db.select().from(schema.ajustes).where(eq(schema.ajustes.clave, 'modulos'));
	if (f?.valor) return [...(f.valor as string[]), ...dePartner];
	if (esCommunity()) return [...MODULOS_GRATIS, ...(await modulosDeRegistro())];
	return [...MODULOS_DE_SERIE, ...dePartner];
}

/*
 * El catálogo entero, para enseñarlo: cada trampa con su ficha, si entra en la
 * suscripción del cliente y, si es de pago, si su licencia la cubre
 * (candado.ts). Solo se despliega lo disponible, que cumple las dos: una de
 * pago sin licencia se quedaría en espera.
 */
export async function catalogoConSuscripcion() {
	const permitidos = new Set(await autorizados());
	const cubre = await coberturaLicencia();
	return honeycosas().map((h) => {
		const incluida = permitidos.has(h.id);
		const licencia = cubre(h.id);
		return {
			...h,
			incluida,
			licencia,
			disponible: incluida && licencia === 'cubierta',
			/* La desarrolla y la firma el partner de este nodo, no SeguridadSI. */
			dePartner: esDePartner(h.id),
			/* En Community: el catálogo la enseña y lleva a registrarse. */
			conRegistro: esCommunity() && esDeRegistro(h.id)
		};
	});
}

/*
 * Por qué una trampa del catálogo no se puede desplegar, en pocas palabras; null
 * si se puede. Lo de pago se nombra por su edición, Cloud (Kino, 2026-11-03): en
 * un nodo Community una trampa de pago no está en ninguna suscripción, viene en
 * Cloud. Las de registro se activan gratis (docs/diseno/registro-community.md).
 */
export function porQueNo(m: { id: string; incluida: boolean; licencia: Cobertura }) {
	if (m.licencia === 'registro.caducado') return 'Your registration has expired';
	if (m.licencia === 'registro.sin') return 'Free with one click';
	if (!m.incluida) {
		if (!esCommunity()) return 'Not included in your subscription';
		if (esDeRegistro(m.id)) return 'Free with one click';
		return esDePago(m.id) ? 'Included in Sugardaddy Cloud' : 'Not included in your subscription';
	}
	if (m.licencia === 'licencia.revocada') return 'Your Cloud license has been revoked';
	if (m.licencia === 'licencia.sin-registro')
		return 'Your Cloud license is not in the transparency log';
	if (m.licencia === 'licencia.caducada') return 'Your Cloud license has expired';
	if (m.licencia === 'licencia.espera') return 'Waiting for your Cloud license';
	if (m.licencia === 'licencia.sin') return 'Not in your Cloud license';
	return null;
}

export async function trampasAutorizadas() {
	const permitidos = new Set(await autorizados());
	return honeycosas().filter((h) => permitidos.has(h.id));
}

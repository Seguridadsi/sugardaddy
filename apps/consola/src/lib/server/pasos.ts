// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los pasos de una trampa a mano (manual@1, docs/diseno/modulo-despliegue.md
 * §6.3): lo que enseña su ficha y su descarga. Se enseña y se descarga
 * siempre lo que se guardó al generarlos (trampas.manual), aunque el módulo
 * haya cambiado después: así se retira exactamente lo que se puso.
 */
import { eq, inArray } from 'drizzle-orm';
import {
	bloqueDeVariables,
	SECRETOS,
	exportar,
	formatosDe,
	renderizar,
	sha256Pasos,
	validarParametros,
	variablesDeVia
} from '@sugardaddy/contrato';
import type {
	Colocacion,
	ContextoManual,
	Destino,
	FormatoPasos,
	Honeycosa,
	Marca,
	PartePasos,
	PasosGenerados,
	Resultado,
	TrampaDelCliente,
	Via
} from '@sugardaddy/contrato';
import { honeycosas } from './catalogo';
import { db, schema as s } from './db';
import { rotacionEnCurso } from './rotacion-manual';
import type { Bd } from './destinos';
import { hechosDe } from './hechos';
import { ceboSinClave } from './contexto-cebo';
import { claveNodo } from './marca-secretos-nodo';
import { contextoCeboDelNodo } from './migas-nodo';
import { nonceAbierto } from './pruebas';
import { claveDelNodo } from './secretos';
import { comprobarSello } from './sello-pasos';

/*
 * Lo que dice trampas.donde de una trampa a mano: no la pone ningún sensor,
 * así que no escucha en ningún sitio. La consola enseña su destino; esto solo
 * lo ve una consola anterior, tras una vuelta atrás, hasta que su plan la
 * deja «en espera» (no conoce el módulo).
 */
export const DONDE_MANUAL = 'pasos a mano';

/* Los parámetros de una honeycosa que apuntan a otra trampa del cliente (x-trampa, §2.5). */
export function parametrosConTrampa(h: Honeycosa): { parametro: string; modulos: string[] }[] {
	return Object.entries(h.parametros.properties).flatMap(([parametro, def]) => {
		const x = (def as { 'x-trampa'?: { modulos?: unknown } } | undefined)?.['x-trampa'];
		if (!x) return [];
		const modulos = Array.isArray(x.modulos)
			? x.modulos.filter((m): m is string => typeof m === 'string')
			: [];
		return [{ parametro, modulos }];
	});
}

/* Las trampas a las que apuntan unos parámetros (los valores de sus x-trampa), sin repetir. */
export function objetivosDe(h: Honeycosa, parametros: Record<string, unknown>): string[] {
	const ids = parametrosConTrampa(h).map(({ parametro }) => parametros[parametro]);
	return [...new Set(ids.filter((v): v is string => typeof v === 'string' && v !== ''))];
}

/* Las colocaciones en que una trampa recibe y puede ser la señal de otra (§2.4), como el elector. */
const RECIBEN: readonly Colocacion[] = ['colocada', 'comprobada', 'degradada'];

export type OpcionObjetivo = {
	id: string;
	nombre: string;
	destino: string;
	motivo: string | null;
	/* De cara a internet: se puede elegir, pero van después y se dice. */
	externa: boolean;
};

/*
 * El desplegable de cada parámetro x-trampa (§2.5): las trampas del cliente
 * de esos módulos, primero las que valen y, de ellas, las de dentro de la red
 * antes que las de cara a internet (lo sembrado está dentro: quien lo encuentra
 * llega por la red, y un RDP expuesto mezclaría su señal con el ruido de fuera). Las que no (no están puestas, se
 * están retirando o su destino no tiene dirección) salen con su motivo, sin
 * poder elegirlas. El servidor lo vuelve a mirar al guardar (el elector).
 */
export function opcionesDeObjetivo(
	h: Honeycosa,
	trampas: Record<string, TrampaDelCliente>
): Record<string, OpcionObjetivo[]> {
	const motivoDe = (t: TrampaDelCliente) => {
		if (t.colocacion === 'retirando') return 'it is being removed';
		if (!RECIBEN.includes(t.colocacion)) return 'it is not deployed yet';
		if (!t.direccion) return `${t.destinoNombre || 'its target'} has no address`;
		return null;
	};
	return Object.fromEntries(
		parametrosConTrampa(h).map(({ parametro, modulos }) => [
			parametro,
			Object.entries(trampas)
				.filter(([, t]) => modulos.includes(t.modulo))
				.map(([id, t]) => ({
					id,
					nombre: t.nombre,
					destino: t.destinoNombre,
					motivo: motivoDe(t),
					externa: t.externa === true
				}))
				.sort(
					(a, b) =>
						Number(a.motivo !== null) - Number(b.motivo !== null) ||
						Number(a.externa) - Number(b.externa) ||
						a.nombre.localeCompare(b.nombre, 'en')
				)
		])
	);
}

/*
 * Para los pasos, las trampas a las que apuntan (ContextoManual.trampas): la
 * dirección de su destino y sus parámetros con los valores por defecto de su
 * módulo, que es lo que valida y guarda renderizar.
 */
async function trampasParaPasos(bd: Bd, ids: string[]): Promise<ContextoManual['trampas']> {
	if (!ids.length) return {};
	const catalogo = new Map(honeycosas().map((h) => [h.id, h]));
	const filas = await bd
		.select({
			id: s.trampas.id,
			modulo: s.trampas.modulo,
			parametros: s.trampas.parametros,
			destino: s.destinos,
			sensor: s.sensores
		})
		.from(s.trampas)
		.leftJoin(s.destinos, eq(s.destinos.id, s.trampas.destino))
		.leftJoin(s.sensores, eq(s.sensores.id, s.destinos.sensor))
		.where(inArray(s.trampas.id, ids));
	return Object.fromEntries(
		filas.map((f) => {
			const h = catalogo.get(f.modulo);
			const p = h && validarParametros(h.parametros, f.parametros);
			const direccion = f.destino
				? hechosDe(f.destino, f.sensor)['destino.direccion']?.valor
				: null;
			return [
				f.id,
				{
					...(typeof direccion === 'string' ? { direccion } : {}),
					parametros: p && p.ok ? p.valor : f.parametros
				}
			];
		})
	);
}

/* Las variables de contexto que salen de las trampas de contenedor del nodo (manual.ts, valoresDeContexto). */
const DE_LAS_TRAMPAS = ['marca', 'acceso', 'migas', 'mundo.equipos', 'mundo.dominio'];

/*
 * Los pasos de una vía manual@1 para una trampa en un destino (renderizar,
 * §6.3), con los datos de hoy del destino (su nombre y su dirección), de las
 * trampas a las que apunta y, con la tanda de conectores (§2.5.2), de su
 * baliza (balizaUrl: la URL acuñada al darla de alta, o null si no acuña)
 * para que las vías de nube peguen ${baliza_url} en un webhook, en una app
 * o en una línea de CSS. Se guardan tal cual en trampas.manual: los de
 * poner y también los de quitar, para retirar luego exactamente lo que se
 * puso aunque el módulo cambie.
 */
export async function generarPasos(
	bd: Bd,
	h: Honeycosa,
	via: Via,
	trampa: { id: string; nombre: string },
	d: Destino,
	parametros: Record<string, unknown>,
	balizaUrl: string | null = null
): Promise<Resultado<PasosGenerados>> {
	const direccion = d.hechos['destino.direccion']?.valor;
	/*
	 * Lo de los ficheros cebo (marca, acceso, migas, mundo): solo si los pasos de
	 * la vía lo usan, que no cuesta nada al resto. Una variable vacía no es un
	 * error: un nodo sin trampas de contenedor sigue pudiendo colocar el fichero.
	 */
	const { usos } = variablesDeVia(via, h.parametros);
	const delContexto = usos.flatMap((u) =>
		u.variable.de === 'contexto' ? [u.variable.nombre] : []
	);
	if (ceboSinClave(delContexto, claveNodo()))
		return {
			ok: false,
			errores: [
				'This node has no key for marking secrets (CLAVE_SECRETOS): a bait file that carries a mark, an access or crumbs cannot be generated without it.'
			]
		};
	const cebo = delContexto.some((n) => DE_LAS_TRAMPAS.includes(n))
		? await contextoCeboDelNodo(bd, trampa.id, d.id)
		: null;
	return renderizar(h, via.id, parametros, {
		trampa,
		destino: {
			id: d.id,
			nombre: d.nombre,
			...(typeof direccion === 'string' ? { direccion } : {})
		},
		trampas: await trampasParaPasos(bd, objetivosDe(h, parametros)),
		generado: new Date().toISOString(),
		...(balizaUrl !== null ? { baliza_url: balizaUrl } : {}),
		...(cebo
			? {
					...(cebo.marca ? { marca: cebo.marca } : {}),
					...(cebo.acceso ? { acceso: cebo.acceso } : {}),
					migas: cebo.migas,
					mundo: cebo.mundo
				}
			: {})
	});
}

/* Las partes que se descargan desde la ficha: la de probar, con el código de su prueba abierta. */
export const PARTES: readonly PartePasos[] = ['colocar', 'retirar', 'probar'];
export const FORMATOS: readonly FormatoPasos[] = ['ps1', 'sh', 'md', 'txt'];

/* Cómo se llama cada campo de una marca para el cliente. */
function campoDeMarca(campo: Marca['campo']): string {
	if (campo === 'origen.usuario') return 'user';
	if (campo === 'origen.ip') return 'source IP';
	if (campo === 'origen.equipo') return 'machine';
	return `field "${campo.slice('detalle.'.length)}"`;
}

/* La marca con que se le atribuyen los eventos de su objetivo, en una frase (§8.5). */
export function textoMarca(m: Marca): string {
	return 'igual' in m
		? `${campoDeMarca(m.campo)} "${m.igual}"`
		: `${campoDeMarca(m.campo)} containing "${m.contiene}"`;
}

/*
 * Lo que enseña la ficha de unos pasos guardados: el bloque de variables
 * (para copiarlo primero), los pasos de colocar y de retirar, en qué se
 * pueden descargar y si siguen siendo los que se generaron (su sha256). Unos
 * pasos que no cuadran se enseñan, pero no se descargan.
 */
export function fichaDePasos(p: PasosGenerados) {
	return {
		lenguaje: p.lenguaje,
		via: p.nombres.via,
		modulo: p.nombres.modulo,
		versionModulo: p.versionModulo,
		destino: p.nombres.destino,
		generado: p.generado,
		sha256: p.sha256,
		/* El sello, la versión firmada por el nodo (BAL-10): el .md y el script lo llevan para compararlo. */
		sello: p.sello ?? null,
		integros: sha256Pasos(p) === p.sha256,
		bloque: bloqueDeVariables(p),
		/* Con lenguaje «ninguno» no hay bloque: las variables se dicen una a una. */
		variables: Object.entries(p.variables).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
		pasos: p.pasos,
		retirada: p.retirada,
		formatos: formatosDe(p),
		marca: p.marca ? textoMarca(p.marca) : null
	};
}
export type FichaDePasos = ReturnType<typeof fichaDePasos>;

/*
 * Un fichero de los pasos de una trampa (exportar, §6.3): el script de una
 * parte en su lenguaje o el documento para la gestión de cambios. La parte de
 * probar lleva el código (nonce) de su prueba abierta (§8.3): sin prueba
 * abierta no hay script de prueba. El script de colocar de unos pasos con
 * secretos lleva su valor (la clave con que firma la tarea de un vigía, que
 * no se guarda con los pasos ni se enseña en la ficha): si no se puede leer,
 * no se descarga. Cada descarga deja su línea en la auditoría con la huella
 * de lo descargado, nunca el secreto. Unos pasos con un secreto que ya no existe (los
 * de antes del código de alta, con «baliza_clave»: la clave misma en el script, ZR-6) no
 * se descargan: hay que regenerarlos («secreto-viejo»).
 *
 * Antes de servirlos se comprueba su sello (BAL-10): el HMAC con la clave del
 * nodo que autentica que los generó este nodo y nadie los cambió luego en la
 * base de datos. Si no cuadra, no se descargan («sello-roto»); si el nodo ya no
 * puede comprobarlo (su clave falta o cambió), hay que regenerarlos
 * («sello-ilegible»). Sin sello, solo en un nodo sin clave (con el sha256 a
 * secas); con clave, hay que regenerarlos («sin-sello»).
 */
export async function descargarPasos(
	quien: string,
	id: string,
	formato: FormatoPasos,
	parte: PartePasos,
	/* Los de la rotación a mano en curso (rotacion-manual.ts): los que ponen la copia nueva. */
	o: { rotacion?: boolean } = {}
): Promise<
	| { nombre: string; tipo: string; contenido: Uint8Array }
	| 'no-existe'
	| 'sin-pasos'
	| 'sin-prueba'
	| 'otro-lenguaje'
	| 'no-cuadran'
	| 'sello-roto'
	| 'sello-ilegible'
	| 'sin-sello'
	| 'sin-secreto'
	| 'secreto-viejo'
> {
	const [t] = await db
		.select({ manual: s.trampas.manual })
		.from(s.trampas)
		.where(eq(s.trampas.id, id));
	if (!t) return 'no-existe';
	const p = o.rotacion ? ((await rotacionEnCurso(db, id))?.colocacion.pasos ?? null) : t.manual;
	if (!p) return 'sin-pasos';
	if (o.rotacion && parte === 'probar') return 'sin-prueba';
	const nonce = parte === 'probar' && p.prueba ? await nonceAbierto(id) : null;
	if (parte === 'probar' && !nonce) return 'sin-prueba';
	if (!formatosDe(p).includes(formato)) return 'otro-lenguaje';
	if (sha256Pasos(p) !== p.sha256) return 'no-cuadran';
	if (p.sello) {
		const sello = comprobarSello(p.sha256, p.sello);
		if (sello === 'sin-clave' || sello === 'otra-clave') return 'sello-ilegible';
		if (sello !== 'ok') return 'sello-roto';
	} else if (claveDelNodo()) {
		/*
		 * Con clave en el nodo, unos pasos sin sello no se sirven: si no, borrar el
		 * sello en la base de datos bastaba para que se descargaran cambiados
		 * (auditoría C08). Los de antes del sello se regeneran desde la ficha.
		 */
		return 'sin-sello';
	}
	const conSecretos = parte === 'colocar' && (formato === 'ps1' || formato === 'sh');
	if (conSecretos && p.secretos?.some((x) => !(SECRETOS as readonly string[]).includes(x)))
		return 'secreto-viejo';
	const secretos: Record<string, string> | null | undefined =
		conSecretos && p.secretos?.length ? null : undefined;
	if (secretos === null) return 'sin-secreto';
	const f = exportar(p, formato, {
		parte,
		...(nonce ? { nonce } : {}),
		...(secretos ? { secretos } : {})
	});
	await db.insert(s.auditoria).values({
		quien,
		accion: 'steps downloaded',
		detalle: { id, formato, parte, pasos: p.sha256, ...(o.rotacion ? { rotacion: true } : {}) }
	});
	return f;
}

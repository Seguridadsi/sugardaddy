// SPDX-License-Identifier: AGPL-3.0-only
import { createHash } from 'node:crypto';
import { EJECUTORES } from './ejecutores.ts';
import { viaDe } from './honeycosa.ts';
import type { CargaManual, Honeycosa, Marca, Paso } from './tipos.ts';
import { SECRETOS, variablesDeVia, type Resultado, type VariableDeVia } from './validar.ts';

/*
 * La vía manual (docs/diseno/modulo-despliegue.md §6.3): los pasos que da la
 * consola para que el cliente ponga, compruebe y retire una honeycosa con sus
 * propias manos en un destino sin agente, y su exportación a .ps1, .sh, .md y
 * .txt. Puro: sin base de datos, ficheros, red ni reloj (la hora llega en el
 * contexto). El sha256 es el de node:crypto, como en cadena.ts.
 *
 * En los textos para el cliente, cada ${…} se sustituye por su valor (Svelte
 * lo escapa al pintarlo). En las órdenes y en las comprobaciones, nunca: el
 * script empieza con un bloque de variables con cada valor como literal entre
 * comillas simples, y el código las usa ($sd.<clave> en PowerShell, SD_<CLAVE>
 * en sh). Un valor con saltos de línea o caracteres de control no se acepta.
 *
 * Un secreto (la clave con que firma la tarea de una trampa vigía, SECRETOS en
 * validar.ts) no se guarda con los pasos: solo su nombre, en «secretos». Su valor lo
 * da quien exporta el script de colocar; en la ficha y en el documento de cambios
 * sale tapado (SECRETO_TAPADO), así que copiar los pasos a mano no lo lleva.
 */

export type LenguajeManual = CargaManual['lenguaje'];
export type FormatoPasos = 'ps1' | 'sh' | 'md' | 'txt';
/* Qué pasos lleva un script: los de colocar, los de retirar o los de la prueba. */
export type PartePasos = 'colocar' | 'retirar' | 'probar';

export interface PasoGenerado {
	n: number;
	texto: string;
	orden?: string;
	comprobar?: string;
}

export interface ContextoManual {
	trampa: { id: string; nombre: string };
	destino: { id: string; nombre: string; direccion?: string };
	/*
	 * Las trampas del cliente por id, para los parámetros con x-trampa: la
	 * dirección de su destino y sus parámetros ya validados (con sus default).
	 */
	trampas: Record<string, { direccion?: string; parametros: Record<string, unknown> }>;
	/*
	 * La URL de la baliza de esta honeycosa (§2.5), para las vías de nube que
	 * la pegan en un webhook o en un píxel: solo cuando el módulo acuña baliza
	 * (las de fichero y las de la tanda de conectores, H28–H31).
	 */
	baliza_url?: string | null;
	/*
	 * Para los ficheros cebo que se dejan en equipos reales (los pone la consola
	 * en pasos.ts; ninguno es obligatorio):
	 * - marca: un secreto marcado (32 hex) para esta trampa y este destino.
	 * - acceso: «engk_» + otra marca, la forma del portal de agentes.
	 * - migas: las trampas de contenedor del nodo con un acceso Tmp- cada una.
	 * - mundo: los mismos equipos con el usuario y la clave del mundo común, y su dominio.
	 * Sin marca ni acceso se derivan de los ids (cebo32): siguen siendo cebo, pero la
	 * consola no los enlaza. Sin migas ni mundo, vacíos: no es un error.
	 */
	marca?: string;
	acceso?: string;
	migas?: string;
	mundo?: { equipos: string; dominio: string };
	/* Cuándo se generan (ISO): renderizar no mira el reloj. */
	generado: string;
}

export interface PasosGenerados {
	version: 1;
	trampa: string;
	destino: string;
	via: string;
	modulo: string;
	versionModulo: string;
	/* Para la cabecera y el documento de cambios: lo guardado se explica solo aunque el módulo cambie. */
	nombres: { trampa: string; destino: string; via: string; modulo: string };
	lenguaje: LenguajeManual;
	generado: string;
	/* Las del bloque, ya como texto: clave (con _ en lugar de .) → valor. */
	variables: Record<string, string>;
	/*
	 * Los secretos que usan los pasos de colocar (baliza_alta), sin su valor: van en el
	 * bloque del script de colocar solo al exportarlo con ellos. Sin ninguno, no está
	 * (así el sha256 de los pasos de antes no cambia).
	 */
	secretos?: string[];
	pasos: PasoGenerado[];
	retirada: PasoGenerado[];
	/* Fuente «trampa»: la marca con los valores reales, con la que se le atribuyen los eventos del objetivo (§8.5). */
	marca?: Marca;
	/*
	 * Los pasos y la marca de la prueba tal como los escribió el módulo, con sus
	 * ${…}: probar() los rellena con estas variables y el nonce al pulsar «Probar».
	 */
	prueba?: { pasos: PasoGenerado[]; marca?: Marca; ventanaMin: number };
	/* Del JSON canónico de todo lo demás. */
	sha256: string;
	/*
	 * El sello: un HMAC del sha256 con la clave del nodo (sello-pasos.ts en la
	 * consola), que autentica que estos pasos los generó este nodo y nadie los
	 * cambió luego en la base de datos (BAL-10). Lo pone la consola al guardarlos
	 * y lo comprueba al descargarlos; en el .md y en la cabecera del script sale
	 * como «seal», la versión que el administrador compara con lo que revisó.
	 * Sin él (unos pasos de antes, o un nodo sin clave) se cae al sha256 a secas.
	 */
	sello?: string;
}

const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const NONCE = /^[a-z0-9]{8}$/;
/* Quita las repeticiones de un carácter al final, sin expresión regular (lineal siempre). */
function sinFinal(t: string, c: string): string {
	let n = t.length;
	while (n > 0 && t[n - 1] === c) n--;
	return t.slice(0, n);
}
/* Sin $ ni { en el nombre: así la búsqueda es lineal aunque el texto traiga muchos «${» sin cerrar. */
const HUECO = /\$\{([^${}]*)\}/g;
/* Una clave que el código puede nombrar: $sd.<clave>, SD_<CLAVE>. */
const IDENTIFICADOR = /^[A-Za-z_][A-Za-z0-9_]*$/;

/*
 * Lo que un valor no puede llevar: saltos de línea y caracteres de control
 * (también los de Unicode, U+2028 y U+2029), mitades sueltas de un par
 * sustituto (no se pueden escribir en UTF-8) y los que invierten la dirección
 * del texto, que harían que un literal se viera distinto de lo que es.
 */
const PROHIBIDO = /[\p{Cc}\p{Cs}\u2028\u2029\u202A-\u202E\u2066-\u2069]/u;

/*
 * Un valor que va a una orden y es, él solo o en uno de sus trozos separados
 * por «;», un comodín suelto («*» o «?»): en un `-like` casa con todo. Un
 * excluir='*' silenciaría todas las lecturas de un vigía (BAL-10), así que no
 * se genera. Los patrones de cada módulo ya lo rechazan al guardar; esto es el
 * mismo corte, pero en un solo sitio, para cualquier módulo.
 */
const COMODIN_SUELTO = /^[*?]$/;
const trozos = (valor: string) => valor.split(';').map((t) => t.trim());

/* Lo que se ve en lugar de un secreto: en la ficha, en el documento de cambios y al copiar a mano. */
export const SECRETO_TAPADO = '(secret: only in the deploy script downloaded from the console)';

/* La clave en el bloque de variables: destino.direccion → destino_direccion. */
const claveDe = (nombre: string) => nombre.replaceAll('.', '_');

const porCodigo = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/* PowerShell: '…', con cada comilla simple doblada (también las tipográficas, que PowerShell trata igual). */
export function literalPowershell(valor: string): string {
	return `'${valor.replace(/['\u2018\u2019\u201A\u201B]/g, '$&$&')}'`;
}

/* sh: '…'; dentro, nada es especial salvo la propia comilla, que se cierra, se escapa y se vuelve a abrir. */
export function literalSh(valor: string): string {
	return `'${valor.replaceAll("'", `'\\''`)}'`;
}

function comoTexto(v: unknown): string | undefined {
	if (typeof v === 'string') return v;
	if (typeof v === 'number' && Number.isFinite(v)) return String(v);
	if (typeof v === 'boolean') return String(v);
	return undefined;
}

const ETIQUETAS = {
	'trampa.id': 'Honeypot ID',
	'trampa.nombre': 'Honeypot name',
	'destino.nombre': 'Target name',
	'destino.direccion': 'Target address',
	baliza_url: 'Beacon URL',
	marca: 'Marked secret',
	acceso: 'Bait access',
	migas: 'Hosts of the node',
	'mundo.equipos': 'Hosts of the company',
	'mundo.dominio': 'Company domain'
} as const;

const RE_MARCA = /^[0-9a-f]{32}$/;
const RE_ACCESO = /^engk_[0-9a-f]{32}$/;

/*
 * 32 hex deterministas para un uso, a partir de los ids de la trampa y el
 * destino: lo que valen ${marca}, ${acceso} y las migas cuando la consola no
 * tiene clave del nodo con que marcar. Sigue siendo un cebo (nadie lo conoce
 * sin haberlo leído), pero la consola no lo enlaza con ningún evento.
 */
export function cebo32(uso: string, trampa: string, destino: string): string {
	return createHash('sha256')
		.update(`sd-cebo/1\0${uso}\0${trampa}\0${destino}`)
		.digest('hex')
		.slice(0, 32);
}

/* Los nombres de contexto y su valor: undefined si falta (solo la dirección, la baliza y las migas pueden faltar). */
export function valoresDeContexto(
	c: Omit<ContextoManual, 'generado'>
): Record<keyof typeof ETIQUETAS, string | undefined> &
	Record<'marca' | 'acceso' | 'migas' | 'mundo.equipos' | 'mundo.dominio', string> {
	if (c.marca !== undefined && !RE_MARCA.test(c.marca))
		throw new Error('la marca del contexto no son 32 hex en minúsculas');
	if (c.acceso !== undefined && !RE_ACCESO.test(c.acceso))
		throw new Error('el acceso del contexto no es «engk_» y 32 hex en minúsculas');
	return {
		'trampa.id': c.trampa.id,
		'trampa.nombre': c.trampa.nombre,
		'destino.nombre': c.destino.nombre,
		'destino.direccion': c.destino.direccion || undefined,
		baliza_url: c.baliza_url || undefined,
		marca: c.marca ?? cebo32('fichero', c.trampa.id, c.destino.id),
		acceso: c.acceso ?? `engk_${cebo32('acceso', c.trampa.id, c.destino.id)}`,
		migas: c.migas ?? '',
		'mundo.equipos': c.mundo?.equipos ?? '',
		'mundo.dominio': c.mundo?.dominio ?? ''
	};
}

/* Por qué puede faltar cada variable de contexto, con el texto que ve el cliente. */
function faltaDe(nombre: keyof typeof ETIQUETAS, c: Omit<ContextoManual, 'generado'>): string {
	switch (nombre) {
		case 'destino.direccion':
			return `${c.destino.nombre} has no address; set it in Targets`;
		case 'baliza_url':
			return 'the beacon URL of this honeypot is missing (it is minted when the honeypot is enrolled)';
		default:
			return `the variable ${nombre} is missing`;
	}
}

type Resuelta = { clave: string; origen: string; valor: string; etiqueta: string };

/* Cómo se llama cada parámetro para el cliente, en los errores: su título o, si no tiene, su nombre. */
function tituloDe(h: Honeycosa): (parametro: string) => string {
	const props = h.parametros.properties as Record<string, { title?: unknown } | undefined>;
	return (p) => {
		const t = Object.hasOwn(props, p) ? props[p]?.title : undefined;
		return typeof t === 'string' ? t : p;
	};
}

/* El valor de una variable de la vía, o por qué no lo tiene. */
function resolver(
	v: Exclude<VariableDeVia, { de: 'nonce' } | { de: 'secreto' }>,
	p: Record<string, unknown>,
	c: Omit<ContextoManual, 'generado'>,
	titulo: (parametro: string) => string
): Resuelta | { error: string } {
	const conValor = (
		clave: string,
		origen: string,
		etiqueta: string,
		valor: unknown,
		falta: string
	): Resuelta | { error: string } => {
		if (valor === undefined || valor === null) return { error: `${etiqueta}: ${falta}` };
		const texto = comoTexto(valor);
		if (texto === undefined)
			return { error: `${etiqueta}: is not text, a number or a yes/no value` };
		return { clave, origen, valor: texto, etiqueta };
	};
	switch (v.de) {
		case 'parametro':
			return conValor(
				claveDe(v.parametro),
				`parametro:${v.parametro}`,
				titulo(v.parametro),
				Object.hasOwn(p, v.parametro) ? p[v.parametro] : undefined,
				'is missing, and the steps use it'
			);
		case 'contexto': {
			const valores = valoresDeContexto(c);
			return conValor(
				claveDe(v.nombre),
				`contexto:${v.nombre}`,
				ETIQUETAS[v.nombre],
				valores[v.nombre],
				faltaDe(v.nombre, c)
			);
		}
		case 'objetivo-direccion':
		case 'objetivo': {
			const etiqueta = titulo(v.parametro);
			const id = Object.hasOwn(p, v.parametro) ? p[v.parametro] : undefined;
			if (typeof id !== 'string' || id === '')
				return { error: `${etiqueta}: the honeypot it points to is missing` };
			const t = Object.hasOwn(c.trampas, id) ? c.trampas[id] : undefined;
			if (!t) return { error: `${etiqueta}: honeypot ${id} does not exist` };
			if (v.de === 'objetivo-direccion')
				return conValor(
					claveDe(`${v.parametro}.direccion`),
					`objetivo:${v.parametro}:direccion`,
					etiqueta,
					t.direccion || undefined,
					`the target of honeypot ${id} has no address; set it in Targets`
				);
			/* En sh el campo llega en mayúsculas: cómo se escribe lo dicen los parámetros del objetivo. */
			const campo = v.exacto
				? Object.hasOwn(t.parametros, v.campo)
					? v.campo
					: undefined
				: Object.keys(t.parametros).find((k) => k.toUpperCase() === v.campo);
			if (campo === undefined) {
				const nombre = v.exacto
					? v.campo
					: `the parameter for SD_${v.parametro.toUpperCase()}_${v.campo}`;
				return { error: `${etiqueta}: honeypot ${id} has no ${nombre}` };
			}
			return conValor(
				claveDe(`${v.parametro}.${campo}`),
				`objetivo:${v.parametro}:${campo}`,
				etiqueta,
				t.parametros[campo],
				`honeypot ${id} has no ${campo}`
			);
		}
	}
}

function paso(p: Paso, i: number, texto: string): PasoGenerado {
	/* El código se guarda con saltos \n y sin los del final; cada formato pone los suyos. */
	const codigo = (t: string) => t.replace(/\r\n?/g, '\n').replace(/\s+$/, '');
	return {
		n: i + 1,
		texto,
		...(p.orden === undefined ? {} : { orden: codigo(p.orden) }),
		...(p.comprobar === undefined ? {} : { comprobar: codigo(p.comprobar) })
	};
}

const marcaCon = (m: Marca, valor: (t: string) => string): Marca =>
	'igual' in m
		? { campo: m.campo, igual: valor(m.igual) }
		: { campo: m.campo, contiene: valor(m.contiene) };

/* JSON con las claves ordenadas y sin espacios: el mismo objeto da los mismos bytes. */
function canonico(x: unknown): string {
	if (Array.isArray(x)) return `[${x.map(canonico).join(',')}]`;
	if (x !== null && typeof x === 'object') {
		const o = x as Record<string, unknown>;
		return `{${Object.keys(o)
			.filter((k) => o[k] !== undefined)
			.sort(porCodigo)
			.map((k) => `${JSON.stringify(k)}:${canonico(o[k])}`)
			.join(',')}}`;
	}
	return JSON.stringify(x);
}

/*
 * El sha256 de unos pasos: el del JSON canónico de todo salvo el propio sha256
 * y el sello (que lo pone la consola después, sobre este sha256). No depende
 * del orden de las claves (jsonb lo cambia al guardar).
 */
export function sha256Pasos(
	p: Omit<PasosGenerados, 'sha256' | 'sello'> & { sha256?: string; sello?: string }
): string {
	const { sha256: _s, sello: _h, ...resto } = p;
	return createHash('sha256').update(canonico(resto)).digest('hex');
}

/*
 * La huella de un bloque de variables: el sha256 de sus líneas «clave=valor»
 * (con la clave tal como la escribe el script), con la que el paso inicial del
 * propio script comprueba, antes de aplicar nada, que nadie cambió los valores
 * entre la descarga y la ejecución (BAL-10). Como el destino no tiene la clave
 * del nodo, es una comprobación de integridad sin clave; la autenticación con
 * la clave del nodo es el sello, que mira la consola al descargar.
 */
function huellaDeBloque(
	entradas: readonly (readonly [string, string])[],
	clave: (k: string) => string
): string {
	return createHash('sha256')
		.update(entradas.map(([k, v]) => `${clave(k)}=${v}\n`).join(''))
		.digest('hex');
}

/*
 * Los pasos de una vía manual@1 para una trampa en un destino: los de
 * colocar, los de retirar (se guardan para retirar luego exactamente lo que
 * se puso, aunque el módulo cambie) y la prueba. Los parámetros son los que
 * dio validarParametros. Falla, con un texto por cada causa, si a una variable
 * que usan los pasos le falta el valor (también un objetivo_* sin trampa, sin
 * dirección o sin ese parámetro) o si un valor lleva saltos de línea o
 * caracteres de control: la consola lo enseña como parametros.invalidos.
 * Lanza si la vía no existe o no es manual@1, o si el contexto no tiene la
 * forma que garantiza la consola (ids que no son slug, hora que no es ISO).
 */
export function renderizar(
	h: Honeycosa,
	viaId: string,
	parametros: Record<string, unknown>,
	c: ContextoManual
): Resultado<PasosGenerados> {
	const via = viaDe(h, viaId);
	if (!via) throw new Error(`${h.id} no tiene la vía ${viaId}`);
	if (via.ejecutor !== 'manual@1')
		throw new Error(
			`la vía ${via.id} de ${h.id} es ${via.ejecutor}: solo se generan pasos de una manual@1`
		);
	if (!SLUG.test(c.trampa.id)) throw new Error(`el id de trampa ${c.trampa.id} no es un slug`);
	if (!SLUG.test(c.destino.id)) throw new Error(`el id de destino ${c.destino.id} no es un slug`);
	if (!ISO.test(c.generado)) throw new Error(`la hora ${c.generado} no es ISO (UTC)`);
	const { usos, fallos } = variablesDeVia(via, h.parametros);
	if (fallos.length)
		throw new Error(`la vía ${via.id} de ${h.id} no es válida: ${fallos.join('; ')}`);

	const titulo = tituloDe(h);
	const errores: string[] = [];
	const variables = new Map<string, Resuelta>();
	/* Cada hueco de un texto, por su nombre (${objetivo.direccion}), con su valor. */
	const huecos = new Map<string, string>();
	/* Los secretos que usan sus órdenes: solo el nombre (su valor llega al exportar). */
	const secretos = new Set<string>();
	/* Las variables que acaban en una orden ($sd.<clave>, SD_<CLAVE>): ahí un comodín suelto es peligroso. */
	const enOrden = new Set<string>();
	for (const u of usos) {
		if (u.variable.de === 'nonce') continue;
		if (u.variable.de === 'secreto') {
			secretos.add(u.variable.nombre);
			continue;
		}
		const r = resolver(u.variable, parametros, c, titulo);
		if ('error' in r) {
			errores.push(r.error);
			continue;
		}
		if (PROHIBIDO.test(r.valor)) {
			errores.push(`${r.etiqueta}: contains line breaks or control characters`);
			continue;
		}
		/* PowerShell no distingue mayúsculas en las claves y sh las pone todas en mayúsculas. */
		const otra = [...variables.values()].find(
			(x) =>
				x.clave.toLowerCase() === r.clave.toLowerCase() &&
				(x.clave !== r.clave || x.origen !== r.origen)
		);
		if (otra)
			errores.push(
				`${r.etiqueta}: its variable ${r.clave} is confused with ${otra.clave} (${otra.etiqueta}) in the block`
			);
		else if (r.clave.toLowerCase() === 'nonce')
			errores.push(`${r.etiqueta}: its variable ${r.clave} is confused with the test nonce`);
		else if (SECRETOS.some((k) => k.toLowerCase() === r.clave.toLowerCase()))
			errores.push(`${r.etiqueta}: its variable ${r.clave} is confused with a secret of the steps`);
		else variables.set(r.clave, r);
		if (u.forma === 'texto') huecos.set(u.nombre, r.valor);
		else enOrden.add(r.clave);
	}
	/* Ningún valor que vaya a una orden puede ser un comodín suelto (BAL-10). */
	for (const clave of enOrden) {
		const r = variables.get(clave);
		if (r && trozos(r.valor).some((t) => COMODIN_SUELTO.test(t)))
			errores.push(
				`${r.etiqueta}: "*" or "?" on its own would match everything; narrow it to a full path or an account name`
			);
	}
	for (const [etiqueta, valor] of [
		[ETIQUETAS['trampa.nombre'], c.trampa.nombre],
		[ETIQUETAS['destino.nombre'], c.destino.nombre]
	])
		if (PROHIBIDO.test(valor))
			errores.push(`${etiqueta}: contains line breaks or control characters`);
	if (errores.length) return { ok: false, errores: [...new Set(errores)] };

	/* Una sola pasada: un ${…} que venga dentro de un valor se queda tal cual. */
	const sustituir = (t: string) =>
		t.replace(HUECO, (todo, nombre: string) => huecos.get(nombre) ?? todo);
	const carga = via.carga as CargaManual;
	const fuente = via.senal.fuente;
	const prueba = via.comprobacion?.prueba;
	const sinSha: Omit<PasosGenerados, 'sha256'> = {
		version: 1,
		trampa: c.trampa.id,
		destino: c.destino.id,
		via: via.id,
		modulo: h.id,
		versionModulo: h.versionModulo,
		nombres: {
			trampa: c.trampa.nombre,
			destino: c.destino.nombre,
			via: via.nombre ?? EJECUTORES['manual@1'].nombre,
			modulo: h.nombre
		},
		lenguaje: carga.lenguaje,
		generado: c.generado,
		variables: Object.fromEntries(
			[...variables.keys()].sort(porCodigo).map((k) => [k, variables.get(k)!.valor])
		),
		...(secretos.size ? { secretos: [...secretos].sort(porCodigo) } : {}),
		pasos: carga.pasos.map((p, i) => paso(p, i, sustituir(p.texto))),
		retirada:
			via.retirada.tipo === 'manual'
				? via.retirada.pasos.map((p, i) => paso(p, i, sustituir(p.texto)))
				: [],
		...(fuente.tipo === 'trampa' ? { marca: marcaCon(fuente.marca, sustituir) } : {}),
		...(prueba
			? {
					prueba: {
						pasos: prueba.pasos.map((p, i) => paso(p, i, p.texto)),
						...(prueba.marca ? { marca: marcaCon(prueba.marca, (t) => t) } : {}),
						ventanaMin: prueba.ventanaMin ?? 15
					}
				}
			: {})
	};
	return { ok: true, valor: { ...sinSha, sha256: sha256Pasos(sinSha) } };
}

/* Los ${…} de la prueba con las variables guardadas y el nonce, en una sola pasada. */
function rellenar(t: string, variables: Record<string, string>, nonce: string): string {
	return t.replace(HUECO, (todo, nombre: string) => {
		if (nombre === 'nonce') return nonce;
		const k = claveDe(nombre);
		return Object.hasOwn(variables, k) ? variables[k] : todo;
	});
}

function pruebaCon(p: PasosGenerados, nonce: string): NonNullable<PasosGenerados['prueba']> {
	if (!p.prueba) throw new Error(`los pasos de ${p.trampa} no tienen prueba`);
	const r = (t: string) => rellenar(t, p.variables, nonce);
	return {
		pasos: p.prueba.pasos.map((x) => ({ ...x, texto: r(x.texto) })),
		...(p.prueba.marca ? { marca: marcaCon(p.prueba.marca, r) } : {}),
		ventanaMin: p.prueba.ventanaMin
	};
}

/*
 * La prueba lista para «Probar»: los textos y la marca con las variables con
 * que se generaron los pasos y con el nonce (8 caracteres [a-z0-9]). Las
 * órdenes no cambian: el nonce va en el bloque de variables del script.
 */
export function probar(p: PasosGenerados, nonce: string): NonNullable<PasosGenerados['prueba']> {
	if (!NONCE.test(nonce)) throw new Error(`el nonce ${nonce} no son 8 caracteres [a-z0-9]`);
	return pruebaCon(p, nonce);
}

/* Lo que da «Probar» en una vía que no guarda pasos (una contenedor@1): la prueba ya rellena. */
export interface PruebaDeVia {
	pasos: PasoGenerado[];
	marca?: Marca;
	ventanaMin: number;
	/* Los valores que usa la prueba, con el nonce: para enseñarlos junto a sus órdenes, si las tiene. */
	variables: Record<string, string>;
}

/*
 * La prueba de una vía que no guarda pasos (la de una contenedor@1, §8.3):
 * sus textos y su marca con los parámetros de la trampa, su destino y el
 * nonce, en una sola pasada (un ${…} que venga dentro de un valor se queda
 * tal cual). Las de manual@1 se rellenan con probar(), con lo que se guardó
 * al generar sus pasos. null si la vía no declara prueba. Falla, con un texto
 * por cada causa, si a una variable que usa la prueba le falta el valor (la
 * dirección del destino, sobre todo) o lleva saltos de línea o caracteres de
 * control; lanza si la vía no existe o el nonce no son 8 caracteres [a-z0-9].
 */
export function pruebaDeVia(
	h: Honeycosa,
	viaId: string,
	parametros: Record<string, unknown>,
	c: Omit<ContextoManual, 'generado'>,
	nonce: string
): Resultado<PruebaDeVia> | null {
	const via = viaDe(h, viaId);
	if (!via) throw new Error(`${h.id} no tiene la vía ${viaId}`);
	if (!NONCE.test(nonce)) throw new Error(`el nonce ${nonce} no son 8 caracteres [a-z0-9]`);
	const prueba = via.comprobacion?.prueba;
	if (!prueba) return null;
	const { usos, fallos } = variablesDeVia(via, h.parametros);
	if (fallos.length)
		throw new Error(`la vía ${via.id} de ${h.id} no es válida: ${fallos.join('; ')}`);
	const titulo = tituloDe(h);
	const errores: string[] = [];
	const variables: Record<string, string> = {};
	const huecos = new Map<string, string>([['nonce', nonce]]);
	for (const u of usos) {
		if (!u.prueba || u.variable.de === 'nonce' || u.variable.de === 'secreto') continue;
		const r = resolver(u.variable, parametros, c, titulo);
		if ('error' in r) {
			errores.push(r.error);
			continue;
		}
		if (PROHIBIDO.test(r.valor)) {
			errores.push(`${r.etiqueta}: contains line breaks or control characters`);
			continue;
		}
		if (r.clave.toLowerCase() === 'nonce') {
			errores.push(`${r.etiqueta}: its variable ${r.clave} is confused with the test nonce`);
			continue;
		}
		variables[r.clave] = r.valor;
		if (u.forma === 'texto') huecos.set(u.nombre, r.valor);
	}
	if (errores.length) return { ok: false, errores: [...new Set(errores)] };
	const sustituir = (t: string) =>
		t.replace(HUECO, (todo, nombre: string) => huecos.get(nombre) ?? todo);
	return {
		ok: true,
		valor: {
			pasos: prueba.pasos.map((p, i) => paso(p, i, sustituir(p.texto))),
			...(prueba.marca ? { marca: marcaCon(prueba.marca, sustituir) } : {}),
			ventanaMin: prueba.ventanaMin ?? 15,
			variables: Object.fromEntries(
				[...Object.keys(variables), 'nonce']
					.sort(porCodigo)
					.map((k) => [k, k === 'nonce' ? nonce : variables[k]])
			)
		}
	};
}

/* Los formatos en que se pueden exportar: un script solo en su lenguaje; el documento, siempre. */
export function formatosDe(p: Pick<PasosGenerados, 'lenguaje'>): FormatoPasos[] {
	if (p.lenguaje === 'powershell') return ['ps1', 'md', 'txt'];
	if (p.lenguaje === 'sh') return ['sh', 'md', 'txt'];
	return ['md', 'txt'];
}

const QUE: Record<PartePasos, string> = {
	colocar: 'Deploy',
	retirar: 'Remove',
	probar: 'Test'
};

const FIN: Record<PartePasos, string> = {
	colocar: 'Sugardaddy: steps done. Go back to the console and click "Mark as deployed".',
	retirar: 'Sugardaddy: steps done. Go back to the console and click "I have removed it".',
	probar: 'Sugardaddy: test done. The console will see it when the event arrives.'
};

const LENGUAJES: Record<LenguajeManual, string> = {
	powershell: 'PowerShell',
	sh: 'sh',
	ninguno: 'manual steps, no code'
};

/* Cualquier salto de línea parte un comentario: lo que va detrás nunca puede ser código. */
const lineas = (t: string) => t.split(/\r\n|[\n\r\u2028\u2029\u0085]/);
const comentario = (t: string) => lineas(t).map((l) => (l ? `# ${l}` : '#'));
const codigo = (t: string) => t.split('\n');

const cabecera = (p: PasosGenerados) =>
	`Sugardaddy · honeypot ${p.trampa} · target ${p.destino} · method ${p.via} · ${p.generado} · sha256 ${p.sha256}${p.sello ? ` · seal ${p.sello}` : ''}`;
const subtitulo = (p: PasosGenerados, parte: PartePasos) =>
	`${QUE[parte]} "${p.nombres.trampa}" on ${p.nombres.destino} · ${p.nombres.modulo} ${p.versionModulo} · ${p.nombres.via}`;

/*
 * Las funciones auxiliares de la retirada limpia: la vía que las usa (sdx_* en sh, Sdx-* en
 * PowerShell) apunta, al colocar, qué creó ELLA (el fichero, las carpetas que no estaban) y, al
 * retirar, borra solo eso y solo si quedó vacío: lo que ya era del usuario (.ssh/config, .pgpass,
 * .netrc…) se queda con su contenido original. La memoria es un fichero oculto en el perfil de
 * quien ejecuta; guarda una huella de cada ruta, no la ruta (quien lo lea no saca de ahí dónde
 * están los cebos). Van tras el bloque de variables, también en el .md y el .txt (copiarlas primero),
 * y solo cuando algún paso las usa: los pasos de antes no cambian.
 */
const USA_SH = /\bsdx_[a-z]+/;
const USA_PS = /\bSdx-[A-Za-z]+/;
const usaAuxiliares = (lenguaje: LenguajeManual, ...pasos: (PasoGenerado[] | undefined)[]) => {
	const re = lenguaje === 'sh' ? USA_SH : lenguaje === 'powershell' ? USA_PS : undefined;
	return (
		!!re &&
		pasos.some((l) => (l ?? []).some((x) => re.test(`${x.orden ?? ''}\n${x.comprobar ?? ''}`)))
	);
};

export const AUXILIARES_SH: readonly string[] = [
	'# Helpers: remember what this script created, so that removing it deletes only that.',
	'if [ -n "${HOME:-}" ] && [ -d "$HOME" ]; then sdx_reg="$HOME/.config-sync-index"; else sdx_reg="/var/tmp/.config-sync-index-$(id -u)"; fi',
	`sdx_k() { printf '%s' "$1" | cksum | tr ' ' '-'; }`,
	'# The memory is trusted only if it is a regular file of ours that nobody else can write (no link, own owner, no group/other write).',
	'sdx_ok() { [ -f "$sdx_reg" ] && [ ! -L "$sdx_reg" ] && [ -n "$(find "$sdx_reg" -prune -user "$(id -u)" ! -perm -022 2>/dev/null)" ]; }',
	'sdx_abrir() { [ -e "$sdx_reg" ] || [ -L "$sdx_reg" ] || ( set -C; umask 077; : > "$sdx_reg" ) 2>/dev/null || true; sdx_ok; }',
	'sdx_mio() { sdx_ok && grep -qxF -- "$(sdx_k "$1")" "$sdx_reg"; }',
	'sdx_olvidar() {',
	'\tsdx_ok || return 0',
	'\tsdx_r=$(grep -vxF -- "$(sdx_k "$1")" "$sdx_reg" || true)',
	'\tif [ -n "$sdx_r" ]; then printf \'%s\\n\' "$sdx_r" > "$sdx_reg"; else rm -f -- "$sdx_reg"; fi',
	'}',
	'sdx_nuevo() { if [ -L "$1" ] && [ ! -e "$1" ]; then echo "$1 is a dangling symbolic link: nothing is written through it. Remove the link and run the script again." >&2; exit 1; fi; if [ ! -e "$1" ] && [ ! -L "$1" ]; then sdx_mio "$1" || { sdx_abrir && sdx_k "$1" >> "$sdx_reg"; } || true; fi; }',
	'sdx_mkdir() { if [ -d "$1" ]; then return 0; fi; sdx_mkdir "$(dirname -- "$1")" && sdx_nuevo "$1" && mkdir -- "$1"; }',
	'sdx_limpiar() {',
	'\tsdx_p="$1"',
	'\twhile sdx_mio "$sdx_p"; do',
	'\t\tif [ -d "$sdx_p" ] && [ ! -L "$sdx_p" ]; then rmdir -- "$sdx_p" 2>/dev/null || true',
	'\t\telif [ -f "$sdx_p" ] && [ ! -L "$sdx_p" ] && [ ! -s "$sdx_p" ]; then rm -f -- "$sdx_p"; fi',
	'\t\tif [ -e "$sdx_p" ] || [ -L "$sdx_p" ]; then break; fi',
	'\t\tsdx_olvidar "$sdx_p"',
	'\t\tsdx_p="$(dirname -- "$sdx_p")"',
	'\tdone',
	'}',
	'sdx_fuera() { sdx_olvidar "$1"; sdx_limpiar "$(dirname -- "$1")"; }',
	'sdx_borrar() { if sdx_mio "$1"; then if [ -d "$1" ] && [ ! -L "$1" ]; then :; else rm -f -- "$1"; fi; sdx_fuera "$1"; else echo "$1 was not created by this deploy: left as it is."; fi; }',
	'sdx_ya() { printf \'%s\\n\' "$1 is already in place: nothing to do."; exit 0; }'
];

export const AUXILIARES_PS: readonly string[] = [
	'# Helpers: remember what this script created, so that removing it deletes only that.',
	"$sdxReg = Join-Path $(if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [System.IO.Path]::GetTempPath() }) 'config-sync-index'",
	'# The memory is trusted only if it is a regular file, not a link or junction (it is created readable only by whoever runs this).',
	'function Sdx-Ok { if (-not (Test-Path -LiteralPath $sdxReg)) { return $false }; $i = Get-Item -LiteralPath $sdxReg -Force; (-not $i.PSIsContainer) -and (-not ($i.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) }',
	'function Sdx-Key([string]$p) { $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes(([System.IO.Path]::GetFullPath($p)).ToLowerInvariant())); -join ($h[0..7] | ForEach-Object { $_.ToString("x2") }) }',
	'function Sdx-Mio([string]$p) { (Sdx-Ok) -and (@(Get-Content -LiteralPath $sdxReg) -contains (Sdx-Key $p)) }',
	'function Sdx-Olvidar([string]$p) {',
	'  if (Sdx-Ok) {',
	'    $k = Sdx-Key $p',
	'    $r = @(Get-Content -LiteralPath $sdxReg | Where-Object { $_ -ne $k })',
	'    if ($r.Count) { Set-Content -LiteralPath $sdxReg -Value $r -Encoding ascii } else { Remove-Item -LiteralPath $sdxReg -Force }',
	'  }',
	'}',
	'function Sdx-Nuevo([string]$p) {',
	'  if ((Test-Path -LiteralPath $p) -or (Sdx-Mio $p)) { return }',
	'  if (-not (Test-Path -LiteralPath $sdxReg)) {',
	'    if (Get-Item -LiteralPath $sdxReg -Force -ErrorAction SilentlyContinue) { return }',
	'    New-Item -ItemType File -Path $sdxReg -Force | Out-Null',
	"    if (Get-Command icacls -ErrorAction SilentlyContinue) { & icacls $sdxReg /inheritance:r /grant:r ('*' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value + ':F') | Out-Null }",
	'  }',
	'  if (Sdx-Ok) { Add-Content -LiteralPath $sdxReg -Value (Sdx-Key $p) -Encoding ascii }',
	'}',
	'function Sdx-Mkdir([string]$p) {',
	'  if (Test-Path -LiteralPath $p -PathType Container) { return }',
	'  $padre = Split-Path -Parent $p',
	'  if ($padre -and $padre -ne $p) { Sdx-Mkdir $padre }',
	'  Sdx-Nuevo $p',
	'  New-Item -ItemType Directory -Path $p -Force | Out-Null',
	'}',
	'function Sdx-Limpiar([string]$p) {',
	'  while ($p -and (Sdx-Mio $p)) {',
	'    if (Test-Path -LiteralPath $p -PathType Container) { if (-not ((Get-Item -LiteralPath $p -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and -not @(Get-ChildItem -LiteralPath $p -Force)) { Remove-Item -LiteralPath $p -Force } }',
	'    elseif ((Test-Path -LiteralPath $p) -and ((Get-Item -LiteralPath $p -Force).Length -eq 0)) { Remove-Item -LiteralPath $p -Force }',
	'    if (Test-Path -LiteralPath $p) { break }',
	'    Sdx-Olvidar $p',
	'    $p = Split-Path -Parent $p',
	'  }',
	'}',
	'function Sdx-Fuera([string]$p) { Sdx-Olvidar $p; Sdx-Limpiar (Split-Path -Parent $p) }',
	'function Sdx-Borrar([string]$p) {',
	'  if (Sdx-Mio $p) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }; Sdx-Fuera $p }',
	'  else { Write-Host "$p was not created by this deploy: left as it is." }',
	'}',
	'function Sdx-Ya([string]$p) { Write-Host "$p is already in place: nothing to do."; exit 0 }',
	"# The user profiles where the item goes. Run by a user (the usual case): that user's profile. Run as SYSTEM (Intune, an RMM, a GPO startup script): SYSTEM has no desktop, no Documents and nobody ever opens its files, so it goes into the profile of every person who uses the machine (the ones with an NTUSER.DAT, never Public or Default, nor service or sandbox accounts: see Sdx-NoPersonas). Removing it runs the same way.",
	"function Sdx-EsSistema { if (($PSVersionTable.PSEdition -eq 'Core') -and ($IsWindows -eq $false)) { return $false }; [System.Security.Principal.WindowsIdentity]::GetCurrent().IsSystem }",
	"# Profiles that are not a person's: accounts hidden from the sign-in screen (Winlogon SpecialAccounts\\UserList = 0, how Windows and the tools that create service and sandbox accounts mark them) and disabled local accounts.",
	'function Sdx-NoPersonas {',
	"  $oc = @(); try { $ul = Get-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList' -ErrorAction Stop; $oc = @($ul.PSObject.Properties | Where-Object { ($_.Name -notlike 'PS*') -and ($_.Value -eq 0) } | ForEach-Object { $_.Name }) } catch { }",
	"  $no = @(); foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList' -ErrorAction SilentlyContinue)) {",
	'    $dir = [string](Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath; if (-not $dir) { continue }',
	"    $cuenta = ''; try { $cuenta = (New-Object System.Security.Principal.SecurityIdentifier($k.PSChildName)).Translate([System.Security.Principal.NTAccount]).Value } catch { }",
	"    $nombre = ($cuenta -split '\\\\')[-1]",
	'    $apagada = $false; try { $apagada = -not (Get-LocalUser -SID $k.PSChildName -ErrorAction Stop).Enabled } catch { }',
	"    if (($nombre -and ($oc -contains $nombre)) -or $apagada) { $no += [Environment]::ExpandEnvironmentVariables($dir).TrimEnd('\\') }",
	'  }',
	'  $no',
	'}',
	'function Sdx-Perfiles {',
	'  if (-not (Sdx-EsSistema)) { return ,@($env:USERPROFILE) }',
	'  $sdNo = @(Sdx-NoPersonas)',
	"  $r = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue | Where-Object { (@('Public', 'Default', 'Default User', 'All Users') -notcontains $_.Name) -and -not ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and (Test-Path -LiteralPath (Join-Path $_.FullName 'NTUSER.DAT')) -and ($sdNo -notcontains $_.FullName) } | ForEach-Object { $_.FullName })",
	"  if (-not $r.Count) { throw 'Running as SYSTEM and no user profile found in C:\\Users: run these steps as the user who will use it.' }",
	'  $r',
	'}',
	"# The Documents folder of one of those profiles (the user's own may be redirected).",
	"function Sdx-Documentos([string]$perfil) { if ((-not (Sdx-EsSistema)) -and ($perfil -eq $env:USERPROFILE)) { [Environment]::GetFolderPath('MyDocuments') } else { Join-Path $perfil 'Documents' } }"
];

/* Las variables que pueden ir en el bloque de un script, en orden. */
const delBloque = (variables: Record<string, string>) =>
	Object.keys(variables)
		.filter((k) => IDENTIFICADOR.test(k))
		.sort(porCodigo)
		.map((k) => [k, variables[k]] as const);

/* Lo que se dice cuando los valores del script no son los que generó la consola. */
const AVISO_HUELLA =
	'Sugardaddy: the deploy values do not match the reviewed steps; not running. Generate and download them again.';

/*
 * El paso inicial del .ps1 (BAL-10): antes de nada, rehace la huella del bloque
 * $sd y para si no es la que la consola guardó, para que no se ejecute un script
 * con valores cambiados tras la descarga. SHA256 va en .NET, que PowerShell 5.1
 * ya trae. [char]10 es el salto que usa huellaDeBloque.
 */
function verificacionPowershell(
	entradas: readonly (readonly [string, string])[],
	aviso = AVISO_HUELLA
): string[] {
	if (!entradas.length) return [];
	const huella = huellaDeBloque(entradas, (k) => k);
	return [
		'',
		...comentario(
			'Integrity check: these values are the ones the console generated for the reviewed steps.'
		),
		"$sdParaHuella = ''",
		...entradas.map(
			([k]) =>
				`$sdParaHuella += ${literalPowershell(`${k}=`)} + [string]$sd[${literalPowershell(k)}] + [char]10`
		),
		"$sdHuella = [System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sdParaHuella))).Replace('-','').ToLowerInvariant()",
		`if ($sdHuella -ne ${literalPowershell(huella)}) {`,
		`  throw ${literalPowershell(aviso)}`,
		'}'
	];
}

/*
 * El mismo paso inicial para el .sh: rehace la huella de las variables SD_ con
 * la primera de sha256sum, shasum u openssl que haya y para si no cuadra. Si no
 * hay ninguna no corta (no deja a nadie sin desplegar por no tener la orden):
 * el sello que mira la consola al descargar y la versión del .md siguen estando.
 */
function verificacionSh(entradas: readonly (readonly [string, string])[]): string[] {
	if (!entradas.length) return [];
	const huella = huellaDeBloque(entradas, (k) => `SD_${k.toUpperCase()}`);
	const args = entradas.map(([k]) => `"SD_${k.toUpperCase()}=$SD_${k.toUpperCase()}"`).join(' ');
	return [
		'',
		...comentario(
			'Integrity check: these values are the ones the console generated for the reviewed steps.'
		),
		'if command -v sha256sum >/dev/null 2>&1; then sd_sha=sha256sum',
		'elif command -v shasum >/dev/null 2>&1; then sd_sha="shasum -a 256"',
		'elif command -v openssl >/dev/null 2>&1; then sd_sha="openssl dgst -sha256"',
		'else sd_sha=',
		'fi',
		'if [ -n "$sd_sha" ]; then',
		`\tsd_huella=$(printf '%s\\n' ${args} | $sd_sha 2>/dev/null | grep -oE '[0-9a-f]{64}' | head -n 1)`,
		`\tif [ "$sd_huella" != ${literalSh(huella)} ]; then`,
		`\t\tprintf '%s\\n' ${literalSh(AVISO_HUELLA)} >&2`,
		'\t\texit 1',
		'\tfi',
		'fi'
	];
}

/*
 * PowerShell 5.1 o posterior. Cada orden va en un try: si falla, el script
 * para y dice en qué paso. Una comprobación tiene que dar True como último
 * valor; si no, para con el texto del paso. El código va sin sangrar, para
 * que un here-string (que cierra en la columna 0) siga valiendo.
 */
function scriptPowershell(
	p: PasosGenerados,
	parte: PartePasos,
	pasos: PasoGenerado[],
	variables: Record<string, string>,
	/*
	 * Lo que cambia el script de Intune: código tras la comprobación del bloque, otro final y
	 * discreto (sin los textos de los pasos ni el nombre del producto: el script y su salida
	 * se quedan en el portal de Intune y en el registro del equipo, que puede leer quien
	 * entre en él).
	 */
	o: { prologo?: string[]; fin?: string; discreto?: boolean } = {}
): string {
	const entradas = delBloque(variables);
	const marca = o.discreto ? '' : 'Sugardaddy: ';
	const l = [
		...(o.discreto
			? comentario(`sha256 ${p.sha256}`)
			: [...comentario(cabecera(p)), ...comentario(subtitulo(p, parte))]),
		'#Requires -Version 5.1',
		'Set-StrictMode -Version 3',
		"$ErrorActionPreference = 'Stop'",
		'$sd = @{',
		...entradas.map(([k, v]) => `  ${literalPowershell(k)} = ${literalPowershell(v)}`),
		'}',
		...verificacionPowershell(
			entradas,
			o.discreto ? 'The values do not match the reviewed steps; not running.' : AVISO_HUELLA
		),
		...(usaAuxiliares('powershell', pasos) ? AUXILIARES_PS : []),
		...(o.prologo ?? [])
	];
	for (const x of pasos) {
		const de = `${x.n} of ${pasos.length}`;
		if (o.discreto) l.push('', `# Step ${de}`, `Write-Host ${literalPowershell(`Step ${de}`)}`);
		else {
			l.push('', `# Step ${de}`, ...comentario(x.texto));
			l.push(`Write-Host ${literalPowershell(`Step ${de}: ${x.texto}`)}`);
		}
		if (x.orden !== undefined)
			l.push(
				'try {',
				...codigo(x.orden),
				'} catch {',
				`  throw (${literalPowershell(`${marca}step ${de} failed: `)} + $_)`,
				'}'
			);
		if (x.comprobar !== undefined)
			l.push(
				'$sdComprobado = @(& {',
				...codigo(x.comprobar),
				'})',
				'if ($sdComprobado.Count -eq 0 -or $sdComprobado[-1] -isnot [bool] -or -not $sdComprobado[-1]) {',
				`  throw ${literalPowershell(o.discreto ? `step ${de} did not pass its check` : `Sugardaddy: step ${de} did not pass its check: ${x.texto}`)}`,
				'}'
			);
	}
	l.push('', `Write-Host ${literalPowershell(o.fin ?? FIN[parte])}`);
	return `\uFEFF${l.join('\r\n')}\r\n`;
}

/* Lo que reparte intune@1: el script de colocar o el de limpieza (los pasos de retirar). */
export type ParteIntune = 'colocar' | 'retirar';

/* Lo más que admite Intune en un script de plataforma (200 KB). */
export const MAX_SCRIPT_INTUNE = 200 * 1024;

/* Sin decir qué es: la salida del script se ve en el portal de Intune y en el equipo. */
const FIN_INTUNE: Record<ParteIntune, string> = {
	colocar: 'Done: configuration applied.',
	retirar: 'Done: configuration removed.'
};

/*
 * El script de plataforma de Windows que reparte intune@1 (docs/diseno/intune.md): los pasos
 * de colocar o de retirar de unos pasos generados de una vía manual@1 en powershell, con su
 * bloque de variables y su comprobación, como el .ps1 que se descarga. Dos cosas más, tras
 * comprobar el bloque:
 * - porEquipo: la URL de la baliza lleva detrás /d/<nombre del equipo> (solo letras, cifras
 *   y guiones). El relé toma el token hasta la barra siguiente y guarda la ruta entera: el
 *   evento dice qué equipo fue. El script de limpieza no lo lleva: la retirada de la vía
 *   busca la URL base, que está dentro de la de cada equipo.
 * - perfil: los parámetros de ruta que, si no son absolutos, se toman desde el perfil de
 *   quien ha entrado ($env:USERPROFILE), para que una misma ruta valga en todos los equipos.
 * Va discreto: sin los textos de los pasos ni el nombre del producto, porque el script y lo
 * que escribe se quedan en el portal de Intune y en el registro de la extensión de Intune
 * del equipo, que puede leer quien entre en él. Lleva el sha256 de los pasos, para cotejarlo.
 * Lanza si los pasos no cuadran con su sha256, no son de PowerShell, llevan secretos o el
 * script pasa del tope de Intune.
 */
export function scriptIntune(
	p: PasosGenerados,
	parte: ParteIntune,
	o: { porEquipo: boolean; perfil?: readonly string[] }
): string {
	if (sha256Pasos(p) !== p.sha256)
		throw new Error(`los pasos de ${p.trampa} no cuadran con su sha256: no se reparten`);
	if (p.lenguaje !== 'powershell')
		throw new Error(`los pasos de ${p.trampa} son ${p.lenguaje}: Intune solo corre PowerShell`);
	if (p.secretos?.length)
		throw new Error(`los pasos de ${p.trampa} llevan secretos: no se reparten por Intune`);
	const variables = p.variables;
	const prologo: string[] = [];
	const perfil = (o.perfil ?? []).filter((k) => Object.hasOwn(variables, k));
	if (perfil.length)
		prologo.push(
			'',
			...comentario('A relative path is taken from the profile of the signed-in user.'),
			...perfil.map(
				(k) =>
					`if (-not [System.IO.Path]::IsPathRooted($sd[${literalPowershell(k)}])) { $sd[${literalPowershell(k)}] = Join-Path $env:USERPROFILE $sd[${literalPowershell(k)}] }`
			)
		);
	if (o.porEquipo && parte === 'colocar' && Object.hasOwn(variables, 'baliza_url'))
		prologo.push(
			'',
			...comentario('Each device adds its name to the address.'),
			"$sdEquipo = ([string]$env:COMPUTERNAME -replace '[^A-Za-z0-9-]', '').ToUpperInvariant()",
			"if (-not $sdEquipo) { $sdEquipo = 'UNKNOWN' }",
			"$sd['baliza_url'] = $sd['baliza_url'].TrimEnd('/') + '/d/' + $sdEquipo"
		);
	const texto = scriptPowershell(p, parte, parte === 'colocar' ? p.pasos : p.retirada, variables, {
		prologo,
		fin: FIN_INTUNE[parte],
		discreto: true
	});
	if (new TextEncoder().encode(texto).length > MAX_SCRIPT_INTUNE)
		throw new Error(`el script de ${p.trampa} pasa de los 200 KB que admite Intune`);
	return texto;
}

/*
 * sh POSIX (dash, BusyBox, bash). set -eu: una orden que falla para el
 * script, y la trampa de salida dice en qué paso. Una comprobación tiene que
 * terminar con código 0; si no, para con el texto del paso.
 */
function scriptSh(
	p: PasosGenerados,
	parte: PartePasos,
	pasos: PasoGenerado[],
	variables: Record<string, string>
): string {
	const entradas = delBloque(variables);
	const l = [
		'#!/bin/sh',
		...comentario(cabecera(p)),
		...comentario(subtitulo(p, parte)),
		'set -eu',
		...entradas.map(([k, v]) => `SD_${k.toUpperCase()}=${literalSh(v)}`),
		...verificacionSh(entradas),
		...(usaAuxiliares('sh', pasos) ? ['', ...AUXILIARES_SH] : []),
		'',
		'sd_paso=',
		`trap 'sd_estado=$?; if [ "$sd_estado" -ne 0 ] && [ -n "$sd_paso" ]; then printf "Sugardaddy: step %s failed.\\n" "$sd_paso" >&2; fi' EXIT`
	];
	for (const x of pasos) {
		const de = `${x.n} of ${pasos.length}`;
		l.push('', `# Step ${de}`, ...comentario(x.texto));
		l.push(`printf '%s\\n' ${literalSh(`Step ${de}: ${x.texto}`)}`, `sd_paso=${literalSh(de)}`);
		if (x.orden !== undefined) l.push(...codigo(x.orden));
		if (x.comprobar !== undefined)
			l.push(
				'if ! (',
				...codigo(x.comprobar),
				'); then',
				'\tsd_paso=',
				`\tprintf '%s\\n' ${literalSh(`Sugardaddy: step ${de} did not pass its check: ${x.texto}`)} >&2`,
				'\texit 1',
				'fi'
			);
	}
	l.push('', 'sd_paso=', `printf '%s\\n' ${literalSh(FIN[parte])}`);
	return `${l.join('\n')}\n`;
}

/* Markdown: los caracteres que darían formato, enlaces o HTML, escapados; también un marcador de lista al principio. */
function md(t: string): string {
	return lineas(t)
		.map((l) =>
			l
				.replace(/^\s+/, '')
				.replace(/[\\`*_[\]<>|~#&]/g, '\\$&')
				.replace(/^(\d+)([.)])/, '$1\\$2')
				.replace(/^([-+=])/, '\\$1')
		)
		.join(' ');
}

/* Una valla de código más larga que cualquier tira de ` del contenido. */
function valla(contenido: string, minimo: number): string {
	const tira = Math.max(0, ...[...contenido.matchAll(/`+/g)].map((m) => m[0].length));
	return '`'.repeat(Math.max(minimo, tira + 1));
}

function enLinea(t: string): string {
	const v = valla(t, 1);
	return /^`|`$/.test(t) ? `${v} ${t} ${v}` : `${v}${t}${v}`;
}

function bloqueMd(contenido: string, lenguaje: string, sangria: string): string[] {
	const v = valla(contenido, 3);
	return [`${v}${lenguaje}`, ...contenido.split('\n'), v].map((x) => (x ? sangria + x : x));
}

function bloqueVariables(
	p: Pick<PasosGenerados, 'lenguaje'> & Partial<Pick<PasosGenerados, 'pasos' | 'retirada'>>,
	variables: Record<string, string>
): string {
	const aux = usaAuxiliares(p.lenguaje, p.pasos, p.retirada);
	if (p.lenguaje === 'powershell')
		return [
			'$sd = @{',
			...delBloque(variables).map(
				([k, v]) => `  ${literalPowershell(k)} = ${literalPowershell(v)}`
			),
			'}',
			...(aux ? AUXILIARES_PS : [])
		].join('\n');
	return [
		...delBloque(variables).map(([k, v]) => `SD_${k.toUpperCase()}=${literalSh(v)}`),
		...(aux ? AUXILIARES_SH : [])
	].join('\n');
}

/* Las variables con cada secreto tapado: lo que se enseña y lo que va al documento de cambios. */
const conTapados = (p: Pick<PasosGenerados, 'variables' | 'secretos'>): Record<string, string> => ({
	...p.variables,
	...Object.fromEntries((p.secretos ?? []).map((k) => [k, SECRETO_TAPADO]))
});

/*
 * El bloque de variables de unos pasos tal como empieza su script ($sd = @{…}
 * en PowerShell, SD_<CLAVE>='…' en sh): la consola lo enseña arriba de los
 * pasos, para copiarlo primero (§6.3). Con lenguaje «ninguno» no hay código
 * que lo use: vacío. Un secreto sale tapado: solo lo lleva el script de colocar.
 */
export function bloqueDeVariables(
	p: Pick<PasosGenerados, 'lenguaje' | 'variables' | 'secretos'> &
		Partial<Pick<PasosGenerados, 'pasos' | 'retirada'>>
): string {
	return p.lenguaje === 'ninguno' ? '' : bloqueVariables(p, conTapados(p));
}

const COMPROBAR: Record<LenguajeManual, string> = {
	powershell: 'Check (it must return True):',
	sh: 'Check (it must exit with code 0):',
	ninguno: 'Check:'
};

const textoMarca = (m: Marca) =>
	'igual' in m ? `${m.campo} equal to "${m.igual}"` : `${m.campo} containing "${m.contiene}"`;

/* Lo que no puede faltar en el documento de cambios, sea .md o .txt. */
function documento(p: PasosGenerados, nonce: string | undefined) {
	const prueba = p.prueba ? pruebaCon(p, nonce ?? '(test code)') : undefined;
	return {
		titulo: `Steps for "${p.nombres.trampa}" on ${p.nombres.destino}`,
		intro: `Generated by Sugardaddy on ${p.generado} for change management: what will be done on ${p.nombres.destino}, how it is checked and how it is removed. The commands in each step can be run again without breaking anything.`,
		ficha: [
			['Honeypot', `${p.nombres.trampa}`, p.trampa],
			['Honeypot type', `${p.nombres.modulo}, version ${p.versionModulo}`, p.modulo],
			['Target', p.nombres.destino, p.destino],
			['Method', `${p.nombres.via}, ${LENGUAJES[p.lenguaje]}`, p.via]
		] as const,
		variables: (nonce ? { ...conTapados(p), nonce } : conTapados(p)) as Record<string, string>,
		senal: p.marca
			? `The signal comes through another honeypot: an event of that honeypot with ${textoMarca(p.marca)} (case-insensitive) shows that what is planted here has been used.`
			: undefined,
		prueba: prueba
			? {
					intro: `With "Test" in the console, which gives the test code and waits ${prueba.ventanaMin} minutes for the event.`,
					pasos: prueba.pasos,
					marca: prueba.marca ? `Count the event with ${textoMarca(prueba.marca)}.` : undefined
				}
			: undefined,
		sinPrueba: 'It is verified by the first real event that arrives through its signal.'
	};
}

function documentoMd(p: PasosGenerados, nonce: string | undefined): string {
	const d = documento(p, nonce);
	const fence = p.lenguaje === 'ninguno' ? '' : p.lenguaje === 'sh' ? 'sh' : 'powershell';
	const lista = (pasos: PasoGenerado[]) =>
		pasos.flatMap((x) => {
			const marca = `${x.n}. `;
			const sangria = ' '.repeat(marca.length);
			const l = [`${marca}${md(x.texto)}`];
			if (x.orden !== undefined) l.push('', ...bloqueMd(x.orden, fence, sangria));
			if (x.comprobar !== undefined)
				l.push(
					'',
					`${sangria}${COMPROBAR[p.lenguaje]}`,
					'',
					...bloqueMd(x.comprobar, fence, sangria)
				);
			return [...l, ''];
		});
	const l = [`# ${md(d.titulo)}`, '', md(d.intro), ''];
	for (const [que, nombre, id] of d.ficha) l.push(`- **${que}:** ${md(nombre)} (${enLinea(id)})`);
	l.push(`- **sha256 of the steps:** ${enLinea(p.sha256)}`);
	if (p.sello)
		l.push(
			`- **seal (version signed by the node):** ${enLinea(p.sello)} — it changes whenever the steps are regenerated; check it matches the script you download.`
		);
	l.push('', '## Variables', '');
	if (p.lenguaje === 'ninguno')
		for (const k of Object.keys(d.variables).sort(porCodigo))
			l.push(`- ${enLinea(k)}: ${md(d.variables[k])}`);
	else
		l.push(
			'The steps use them from this block. In the exported script it comes first; if you copy the steps by hand, copy it first.',
			'',
			...bloqueMd(bloqueVariables(p, d.variables), fence, '')
		);
	l.push('', '## What will be done', '', ...lista(p.pasos), '## How it is checked', '');
	if (d.senal) l.push(md(d.senal), '');
	if (d.prueba) {
		l.push(md(d.prueba.intro), '', ...lista(d.prueba.pasos));
		if (d.prueba.marca) l.push(md(d.prueba.marca), '');
	}
	l.push(md(d.sinPrueba), '', '## How it is removed', '', ...lista(p.retirada));
	return `${sinFinal(l.join('\n'), '\n')}\n`;
}

function documentoTxt(p: PasosGenerados, nonce: string | undefined): string {
	const d = documento(p, nonce);
	const plano = (t: string) => lineas(t).join(' ');
	const sangrar = (t: string, s: string) => t.split('\n').map((x) => (x ? s + x : x));
	const lista = (pasos: PasoGenerado[]) =>
		pasos.flatMap((x) => {
			const l = [`${x.n}. ${plano(x.texto)}`];
			if (x.orden !== undefined) l.push('', ...sangrar(x.orden, '    '));
			if (x.comprobar !== undefined)
				l.push('', `   ${COMPROBAR[p.lenguaje]}`, '', ...sangrar(x.comprobar, '    '));
			return [...l, ''];
		});
	const titulo = plano(d.titulo);
	const l = [titulo, '='.repeat([...titulo].length), '', plano(d.intro), ''];
	for (const [que, nombre, id] of d.ficha) l.push(`${que}: ${plano(nombre)} (${plano(id)})`);
	l.push(`sha256 of the steps: ${p.sha256}`);
	if (p.sello)
		l.push(
			`seal (version signed by the node): ${p.sello} (it changes whenever the steps are regenerated; check it matches the script you download)`
		);
	l.push('', 'VARIABLES', '');
	if (p.lenguaje === 'ninguno')
		for (const k of Object.keys(d.variables).sort(porCodigo))
			l.push(`${k}: ${plano(d.variables[k])}`);
	else
		l.push(
			'The steps use them from this block. In the exported script it comes first; if you copy the steps by hand, copy it first.',
			'',
			...sangrar(bloqueVariables(p, d.variables), '    ')
		);
	l.push('', 'WHAT WILL BE DONE', '', ...lista(p.pasos), 'HOW IT IS CHECKED', '');
	if (d.senal) l.push(plano(d.senal), '');
	if (d.prueba) {
		l.push(plano(d.prueba.intro), '', ...lista(d.prueba.pasos));
		if (d.prueba.marca) l.push(plano(d.prueba.marca), '');
	}
	l.push(plano(d.sinPrueba), '', 'HOW IT IS REMOVED', '', ...lista(p.retirada));
	return `${sinFinal(l.join('\n'), '\n')}\n`;
}

/* Cómo se llama lo que se descarga: la parte es un valor guardado; el fichero lo lee el cliente. */
const SUFIJO_FICHERO: Record<PartePasos, string> = {
	colocar: 'deploy',
	retirar: 'remove',
	probar: 'test'
};

/*
 * Un fichero para descargar. .ps1: UTF-8 con BOM y CRLF (PowerShell 5.1 lee
 * como ANSI un fichero sin BOM y rompe las tildes). .sh: UTF-8 sin BOM, LF y
 * sh POSIX. Los dos llevan los pasos de una parte (colocar, por defecto;
 * retirar; o probar, con su nonce en el bloque de variables). .md y .txt: el
 * documento para la gestión de cambios (qué se hace, cómo se comprueba y cómo
 * se retira), con el nonce si se da. Lanza si los pasos no cuadran con su
 * sha256 (no se exporta algo distinto de lo que se generó) o si el formato no
 * es de su lenguaje.
 *
 * El script de colocar de unos pasos con secretos los lleva en su bloque: se dan
 * en «secretos» y, si falta alguno, lanza. Ningún otro fichero los lleva: el
 * documento los tapa y los scripts de retirar y de probar no los usan.
 */
export function exportar(
	p: PasosGenerados,
	formato: FormatoPasos,
	opciones: { parte?: PartePasos; nonce?: string; secretos?: Record<string, string> } = {}
): { nombre: string; tipo: string; contenido: Uint8Array } {
	if (sha256Pasos(p) !== p.sha256)
		throw new Error(`los pasos de ${p.trampa} no cuadran con su sha256: no se exportan`);
	if (!formatosDe(p).includes(formato))
		throw new Error(`los pasos de ${p.trampa} son ${p.lenguaje}: no se exportan como .${formato}`);
	const { parte = 'colocar', nonce } = opciones;
	if (nonce !== undefined && !NONCE.test(nonce))
		throw new Error(`el nonce ${nonce} no son 8 caracteres [a-z0-9]`);
	const base = `sugardaddy-${p.trampa.replace(/[^a-z0-9-]/g, '-')}`;
	const fichero = (nombre: string, tipo: string, texto: string) => ({
		nombre,
		tipo,
		contenido: new TextEncoder().encode(texto)
	});
	if (formato === 'md')
		return fichero(`${base}.md`, 'text/markdown; charset=utf-8', documentoMd(p, nonce));
	if (formato === 'txt')
		return fichero(`${base}.txt`, 'text/plain; charset=utf-8', documentoTxt(p, nonce));
	let pasos = parte === 'colocar' ? p.pasos : p.retirada;
	let variables = p.variables;
	if (parte === 'colocar' && p.secretos?.length) {
		const dados = opciones.secretos ?? {};
		const valores: Record<string, string> = {};
		for (const k of p.secretos) {
			const v = Object.hasOwn(dados, k) ? dados[k] : undefined;
			if (typeof v !== 'string' || v === '' || PROHIBIDO.test(v))
				throw new Error(`los pasos de ${p.trampa} se exportan con su secreto ${k}`);
			valores[k] = v;
		}
		variables = { ...p.variables, ...valores };
	}
	if (parte === 'probar') {
		if (nonce === undefined) throw new Error('la prueba se exporta con su nonce');
		pasos = pruebaCon(p, nonce).pasos;
		variables = { ...p.variables, nonce };
	}
	return formato === 'ps1'
		? fichero(
				`${base}-${SUFIJO_FICHERO[parte]}.ps1`,
				'text/plain; charset=utf-8',
				scriptPowershell(p, parte, pasos, variables)
			)
		: fichero(
				`${base}-${SUFIJO_FICHERO[parte]}.sh`,
				'text/x-shellscript; charset=utf-8',
				scriptSh(p, parte, pasos, variables)
			);
}

// SPDX-License-Identifier: AGPL-3.0-only
import { Ajv2020 } from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { parse } from 'yaml';
import esquemaEvento from './esquemas/evento.schema.json' with { type: 'json' };
import esquemaTrampa from './esquemas/trampa.schema.json' with { type: 'json' };
import esquemaRespuesta from './esquemas/respuesta.schema.json' with { type: 'json' };
import esquemaTrampaV2 from './esquemas/trampa-v2.schema.json' with { type: 'json' };
import esquemaPrueba from './esquemas/prueba.schema.json' with { type: 'json' };
import { normalizar } from './honeycosa.ts';
import { regExpAjv } from './regex-lineal.ts';
import type {
	CargaContenedor,
	CargaIntune,
	CargaManual,
	EsquemaParametros,
	Evento,
	Honeycosa,
	ManifiestoRespuesta,
	ManifiestoTrampa,
	ManifiestoTrampaV2,
	Marca,
	ManifiestoPrueba,
	Paso,
	PruebaSensor,
	Traductor,
	Via
} from './tipos.ts';

export type Resultado<T> = { ok: true; valor: T } | { ok: false; errores: string[] };

// strictRequired avisa en falso con if/then: el campo exigido sí está definido, pero en properties de la raíz.
const ajv = new Ajv2020({
	allErrors: true,
	strict: true,
	strictRequired: false,
	allowUnionTypes: true
});
addFormats.default(ajv);
ajv.addSchema([esquemaEvento, esquemaTrampa, esquemaRespuesta, esquemaTrampaV2, esquemaPrueba]);

const comprobar = {
	evento: ajv.getSchema(esquemaEvento.$id)!,
	trampa: ajv.getSchema(esquemaTrampa.$id)!,
	respuesta: ajv.getSchema(esquemaRespuesta.$id)!,
	trampaV2: ajv.getSchema(esquemaTrampaV2.$id)!,
	prueba: ajv.getSchema(esquemaPrueba.$id)!
};

function errores(validador: (typeof comprobar)[keyof typeof comprobar]): string[] {
	return (validador.errors ?? []).map((e) => `${e.instancePath || '/'} ${e.message}`);
}

/* ${nombre} dentro de un texto: un hueco que se rellena con un parámetro del formulario. */
function huecos(texto: string): string[] {
	return [...texto.matchAll(/\$\{([^${}]*)\}/g)].map((m) => m[1]);
}

/*
 * Huecos que rellena el sensor, no un parámetro (empiezan por «sd.»):
 *  - sd.ipsAnfitrion: las IP de la máquina por las que llega el atacante,
 *    separadas por comas (la de escucha del sensor si es una, o las de sus
 *    interfaces de red si escucha en todas). Para lo que una trampa anuncia
 *    (LOCATION de SSDP, XAddrs de WS-Discovery): dentro del contenedor solo ve
 *    la IP interna de Docker, que la delataría.
 */
/*
 *  - sd.marca: la clave con que la trampa marca los secretos cebo que reparte
 *    (64 hex; marca_nodo.go). La saca la consola de la suya con el id de la
 *    trampa; vacía con una consola anterior, y la trampa no marca.
 */
/*
 *  - sd.migas: las demás trampas del mismo sensor, para nombrarlas en sus
 *    documentos («modulo,direccion,puerto;…»; migas.ts). Vacía con una consola
 *    anterior o si no hay ninguna.
 */
/*
 *  - sd.mundo: la empresa simulada común a las trampas del sensor (dominio,
 *    personas y las demás trampas como equipos: «d=…;e=…;p=…;h=…»;
 *    apps/consola/src/lib/server/mundo.ts). Vacía con una consola o un sensor
 *    anteriores, y la trampa se inventa el suyo.
 */
/*
 *  - sd.accesos: la ruta del socket del sensor por el que la trampa de destino
 *    pregunta si un acceso cebo (Tmp- de las migas, credenciales del portal de
 *    agentes, ficheros cebo) salió de una trampa del nodo (acceso_cebo.go). Las
 *    claves de las emisoras se quedan en el sensor, que no las pasa al
 *    contenedor (docs/diseno/claves-accesos-cebo.md). Vacía con una consola o un
 *    sensor anteriores, y no acepta ninguno.
 */
export const HUECOS_DEL_SENSOR = [
	'sd.ipsAnfitrion',
	'sd.desplazamiento',
	'sd.marca',
	'sd.migas',
	'sd.mundo',
	'sd.accesos'
] as const;

function huecosSinParametro(
	textos: string[],
	parametros: Record<string, unknown>,
	reservados: readonly string[] = []
): string[] {
	return textos
		.flatMap(huecos)
		.filter((h) => !Object.hasOwn(parametros, h) && !reservados.includes(h))
		.map((h) => `\${${h}} no es un parámetro declarado`);
}

/*
 * Los manifiestos se leen como YAML plano: sin etiquetas propias ni anclas que
 * se expandan, para que un módulo no pueda colar nada que no sea datos.
 */
function leerYaml(texto: string): Resultado<unknown> {
	try {
		return {
			ok: true,
			valor: parse(texto, { customTags: [], maxAliasCount: 0, uniqueKeys: true })
		};
	} catch (e) {
		return { ok: false, errores: [`YAML ilegible: ${(e as Error).message}`] };
	}
}

export function validarEvento(dato: unknown): Resultado<Evento> {
	if (!comprobar.evento(dato)) return { ok: false, errores: errores(comprobar.evento) };
	const { senuelo, ...e } = dato as Evento & { senuelo?: Evento['trampa'] };
	/* Un evento de la versión 1 se lee igual que uno de la 2; sus bytes, los que encadenan, no se tocan. */
	return { ok: true, valor: senuelo ? { ...e, trampa: senuelo } : e };
}

type Contenedor = NonNullable<ManifiestoTrampa['contenedor']>;

/*
 * Dentro del contenedor, 1024 o más. El sensor la arranca sin capacidades
 * y con el usuario de la imagen; un puerto por debajo de 1024 solo se
 * abre sin privilegios donde el kernel lo permite (Docker en Linux 4.11 o
 * posterior), no en CentOS/RHEL 7 ni, según cómo, en Podman: la trampa se
 * reiniciaría sin fin. Lo que ve el atacante es «expuesto», que sí puede
 * ser el 53 o el 445.
 */
function puertosBajos(c: Contenedor | undefined): string[] {
	return (c?.puertos ?? [])
		.filter((p) => p.interno < 1024)
		.map(
			(p) =>
				`contenedor.puertos: el interno ${p.interno}/${p.protocolo} tiene que ser 1024 o más (dentro del contenedor la trampa corre sin privilegios); el puerto que ve el atacante es «expuesto»`
		);
}

/*
 * El toque (docs/diseno/salud.md): va al primer puerto TCP que se publica, así que
 * pide alguno, y la ruta solo la usa un GET.
 */
function toqueRaro(c: Contenedor | undefined): string[] {
	const t = c?.toque;
	if (!t) return [];
	return [
		...(c.puertos.some((p) => p.protocolo === 'tcp')
			? []
			: ['contenedor.toque: va al primer puerto TCP y la trampa no publica ninguno']),
		...(t.ruta !== undefined && t.protocolo !== 'http' && t.protocolo !== 'https'
			? [`contenedor.toque.ruta: solo vale con http o https, no con ${t.protocolo}`]
			: [])
	];
}

function fallosDeTraductor(ev: Traductor): string[] {
	const fuera = (nombre: string, campo: string | undefined) =>
		campo && !ev.detalle?.includes(campo) ? [`${nombre}: ${campo} tiene que estar en detalle`] : [];
	return [
		...fuera('contrasena', ev.contrasena),
		...fuera('coste.tiempo', ev.coste?.tiempo),
		...fuera('coste.bytes', ev.coste?.bytes)
	];
}

/* Todo lo que nombra un parámetro tiene que nombrar uno que exista. */
function parametrosDeContenedor(c: Contenedor | undefined, props: Record<string, unknown>) {
	const textos = [
		...Object.values(c?.entorno ?? {}).map((v) => (typeof v === 'string' ? v : '')),
		...(c?.ficheros ?? []).map((f) => f.contenido),
		...(c?.puertos ?? []).map((p) => (typeof p.expuesto === 'string' ? p.expuesto : ''))
	];
	const nombrados = [
		...Object.values(c?.entorno ?? {}).flatMap((v) => (typeof v === 'string' ? [] : [v.segun])),
		...(c?.puertos ?? []).flatMap((p) => (p.si ? [p.si] : []))
	];
	return [
		...huecosSinParametro(textos, props, HUECOS_DEL_SENSOR),
		...nombrados
			.filter((n) => !Object.hasOwn(props, n))
			.map((n) => `${n} no es un parámetro declarado`)
	];
}

export function validarTrampa(dato: unknown): Resultado<ManifiestoTrampa> {
	if (!comprobar.trampa(dato)) return { ok: false, errores: errores(comprobar.trampa) };
	const m = dato as ManifiestoTrampa;
	const fallos = [
		...puertosBajos(m.contenedor),
		...toqueRaro(m.contenedor),
		...fallosDeTraductor(m.eventos),
		...parametrosDeContenedor(m.contenedor, m.parametros.properties),
		...fallosDeSegun(m.parametros.properties as Record<string, DefParametro>)
	];
	return fallos.length ? { ok: false, errores: fallos } : { ok: true, valor: m };
}

/*
 * x-segun: el valor por defecto de un parámetro que depende de lo elegido en
 * otro, un desplegable (el puerto web de un hipervisor según el producto:
 * 443 para ESXi, 8006 para Proxmox). Lo que no está en «valores» se queda con
 * el default del parámetro. Solo pone el valor cuando no viene: lo que escribe
 * quien despliega manda.
 */
export type XSegun = { campo: string; valores: Record<string, unknown> };

/* Un x-segun bien formado de un parámetro, o undefined (lo raro lo dice fallosDeSegun). */
function segunDe(def: unknown): XSegun | undefined {
	const xs = def && typeof def === 'object' ? (def as DefParametro)['x-segun'] : undefined;
	return xs &&
		typeof xs === 'object' &&
		typeof (xs as XSegun).campo === 'string' &&
		(xs as XSegun).valores &&
		typeof (xs as XSegun).valores === 'object'
		? (xs as XSegun)
		: undefined;
}

function fallosDeSegun(props: Record<string, DefParametro>): string[] {
	const fallos: string[] = [];
	for (const [nombre, def] of Object.entries(props)) {
		if (!def || typeof def !== 'object' || def['x-segun'] === undefined) continue;
		const xs = segunDe(def);
		if (!xs) {
			fallos.push(`parametros.${nombre}: x-segun necesita campo y valores`);
			continue;
		}
		const de = props[xs.campo];
		const opciones = de && typeof de === 'object' ? de.enum : undefined;
		if (!Array.isArray(opciones)) {
			fallos.push(`parametros.${nombre}: x-segun: ${xs.campo} no es un desplegable (enum)`);
			continue;
		}
		const cumple = compilarEsquema(def);
		if (typeof cumple !== 'function') continue;
		for (const [opcion, valor] of Object.entries(xs.valores)) {
			if (!opciones.includes(opcion))
				fallos.push(`parametros.${nombre}: x-segun: ${opcion} no es una opción de ${xs.campo}`);
			else if (!cumple(valor))
				fallos.push(
					`parametros.${nombre}: x-segun: ${JSON.stringify(valor)} no vale para el parámetro`
				);
		}
	}
	return fallos;
}

/* Los valores que faltan y dependen de otro parámetro (x-segun), con lo elegido en aquel o su default. */
function conSegun(
	esquema: EsquemaParametros,
	valores: Record<string, unknown>
): Record<string, unknown> {
	const props = esquema.properties as Record<string, DefParametro>;
	const extra: Record<string, unknown> = {};
	for (const [nombre, def] of Object.entries(props)) {
		const xs = segunDe(def);
		if (!xs || Object.hasOwn(valores, nombre)) continue;
		const de = props[xs.campo];
		const elegido = Object.hasOwn(valores, xs.campo)
			? valores[xs.campo]
			: de && typeof de === 'object'
				? de.default
				: undefined;
		if (typeof elegido === 'string' && Object.hasOwn(xs.valores, elegido))
			extra[nombre] = xs.valores[elegido];
	}
	return { ...valores, ...extra };
}

export function validarRespuesta(dato: unknown): Resultado<ManifiestoRespuesta> {
	if (!comprobar.respuesta(dato)) return { ok: false, errores: errores(comprobar.respuesta) };
	const m = dato as ManifiestoRespuesta;
	const fallos = huecosSinParametro(m.salida, m.parametros.properties);
	return fallos.length ? { ok: false, errores: fallos } : { ok: true, valor: m };
}

export function leerTrampa(yaml: string): Resultado<ManifiestoTrampa> {
	const r = leerYaml(yaml);
	return r.ok ? validarTrampa(r.valor) : r;
}

/*
 * Manifiesto v2 (docs/diseno/modulo-despliegue.md §2.3). El esquema dice la
 * forma; aquí van las reglas que no caben en él (las numera el diseño).
 */

type DefParametro = Record<string, unknown>;
export type XAleatorio = { bases: string[]; sufijo: number; alfabeto?: keyof typeof ALFABETOS };

const ALFABETOS = {
	'minusculas-digitos': 'abcdefghijklmnopqrstuvwxyz0123456789',
	digitos: '0123456789'
};

/*
 * Variables de contexto: las pone la consola y llegan ya validadas (§6.3). En
 * las órdenes van con _ en lugar de punto ($sd.destino_direccion,
 * SD_DESTINO_DIRECCION). Además, ${<x-trampa>.direccion} y
 * ${<x-trampa>.<parametro>}, y ${nonce} solo en comprobacion.prueba.
 *
 * Además ${baliza_url}: la URL de la baliza de esta honeycosa (§2.5), para
 * las de nube que la pegan en un webhook o en un píxel (H28–H31); la acuña
 * la consola al darle de alta, así que solo la llevan esas vías.
 *
 * Y, para los ficheros cebo que se dejan en equipos reales, lo de las trampas
 * de contenedor del nodo (manual.ts, valoresDeContexto): ${marca} (un secreto
 * marcado de esta trampa y este destino), ${acceso} (uno con la forma del portal
 * de agentes, para usar en otras trampas), ${migas} y ${mundo.equipos} (las
 * trampas del nodo como equipos, con un acceso cada una) y ${mundo.dominio}.
 * Estas cinco pueden ir vacías (un nodo sin trampas de contenedor): no es error.
 */
const CONTEXTO = [
	'trampa.id',
	'trampa.nombre',
	'destino.nombre',
	'destino.direccion',
	'baliza_url',
	'marca',
	'acceso',
	'migas',
	'mundo.equipos',
	'mundo.dominio'
] as const;
type Contexto = (typeof CONTEXTO)[number];
const CONTEXTO_PS = CONTEXTO.map((c) => c.replace('.', '_'));
const CONTEXTO_SH = CONTEXTO_PS.map((c) => c.toUpperCase());

/*
 * Los secretos de los pasos: hoy, el código de alta del que la tarea de una trampa vigía
 * saca la clave con que firma sus avisos (EVT-1 y ZR-6, docs/diseno/receptor-baliza.md;
 * hasta el 2026-12 era la clave misma, «baliza_clave»). Solo en las órdenes de colocar
 * ($sd.baliza_alta, SD_BALIZA_ALTA): nunca en un texto, que se enseña, ni en la
 * prueba o la retirada, que no la necesitan. No se guardan con los pasos (manual.ts):
 * la consola pone su valor en el script de colocar al descargarlo, y en lo demás
 * (la ficha, el documento de cambios) sale tapado.
 */
export const SECRETOS = ['baliza_alta'] as const;
export type Secreto = (typeof SECRETOS)[number];

/*
 * Un parámetro que acaba en una orden es numérico o tiene sus valores
 * cerrados: un enum o un pattern anclado de principio a fin. El valor entra
 * como literal escapado en el bloque de variables; así, además, no puede
 * llevar nada que no sea lo esperado.
 */
function seguroEnOrden(def: DefParametro | undefined): boolean {
	if (!def) return false;
	if (def.type === 'integer' || def.type === 'number' || Array.isArray(def.enum)) return true;
	return (
		typeof def.pattern === 'string' && def.pattern.startsWith('^') && def.pattern.endsWith('$')
	);
}

/* Un nombre usado en una vía: en un texto (${…}) o en una orden ($sd.x en PowerShell, SD_X en sh). */
type Uso = { forma: 'texto' | 'ps' | 'sh'; nombre: string; prueba: boolean; donde: string };

/*
 * A qué se refiere un nombre usado en una vía (reglas 5 y 6): un parámetro
 * del módulo, una variable de contexto, la dirección del destino de la trampa
 * objetivo o uno de sus parámetros, o el nonce de la prueba. En sh el campo de
 * un objetivo llega en mayúsculas (exacto: false): cómo se escribe solo lo
 * saben el catálogo y la propia trampa objetivo.
 */
export type VariableDeVia =
	| { de: 'parametro'; parametro: string }
	| { de: 'contexto'; nombre: Contexto }
	| { de: 'objetivo-direccion'; parametro: string }
	| { de: 'objetivo'; parametro: string; campo: string; exacto: boolean }
	| { de: 'nonce' }
	| { de: 'secreto'; nombre: Secreto };

export type UsoDeVia = Uso & { variable: VariableDeVia };

const comoSeEscribe = (u: Uso) =>
	u.forma === 'texto' ? `\${${u.nombre}}` : u.forma === 'ps' ? `$sd.${u.nombre}` : `SD_${u.nombre}`;

function usosDe(v: Via): { usos: Uso[]; fallos: string[] } {
	const lenguaje = v.ejecutor === 'manual@1' ? (v.carga as CargaManual).lenguaje : undefined;
	const usos: Uso[] = [];
	const fallos: string[] = [];
	const texto = (t: string, donde: string, prueba: boolean) => {
		for (const nombre of huecos(t)) usos.push({ forma: 'texto', nombre, prueba, donde });
	};
	/* Sin lenguaje (la prueba de una vía contenedor@1), valen las dos formas. */
	const codigo = (t: string, donde: string, prueba: boolean) => {
		if (t.includes('${'))
			fallos.push(
				`${donde}: es código y no admite \${…}; usa el bloque de variables ($sd.<clave> o SD_<CLAVE>)`
			);
		if (lenguaje !== 'sh') {
			for (const m of t.matchAll(/\$sd\.([A-Za-z_][A-Za-z0-9_]*)/gi))
				usos.push({ forma: 'ps', nombre: m[1], prueba, donde });
			if (/\$sd(?![A-Za-z0-9_]|\.[A-Za-z_])/i.test(t))
				fallos.push(`${donde}: $sd solo se usa como $sd.<clave>`);
		}
		if (lenguaje !== 'powershell')
			for (const m of t.matchAll(/(?<![A-Za-z0-9_])SD_([A-Za-z0-9_]+)/g))
				usos.push({ forma: 'sh', nombre: m[1], prueba, donde });
	};
	const pasos = (lista: Paso[] | undefined, donde: string, prueba: boolean) =>
		lista?.forEach((p, n) => {
			texto(p.texto, `${donde}[${n}].texto`, prueba);
			if (p.orden !== undefined) codigo(p.orden, `${donde}[${n}].orden`, prueba);
			if (p.comprobar !== undefined) codigo(p.comprobar, `${donde}[${n}].comprobar`, prueba);
		});
	const marca = (m: Marca | undefined, donde: string, prueba: boolean) => {
		if (m) texto('igual' in m ? m.igual : m.contiene, donde, prueba);
	};
	if (v.ejecutor === 'manual@1') pasos((v.carga as CargaManual).pasos, 'carga.pasos', false);
	if (v.retirada.tipo === 'manual') pasos(v.retirada.pasos, 'retirada.pasos', false);
	const fuente = v.senal?.fuente;
	if (fuente?.tipo === 'trampa') marca(fuente.marca, 'senal.fuente.marca', false);
	pasos(v.comprobacion?.prueba?.pasos, 'comprobacion.prueba.pasos', true);
	marca(v.comprobacion?.prueba?.marca, 'comprobacion.prueba.marca', true);
	return { usos, fallos };
}

/*
 * Reglas 5 y 6: a qué se refiere un nombre. Un parámetro de otro módulo solo
 * se puede comprobar con el catálogo (validarCatalogo) o con la trampa a la
 * que apunta (renderizar, en manual.ts).
 */
function resolver(
	u: Uso,
	props: Record<string, DefParametro>,
	xTrampa: Set<string>
): { fallo: string } | { variable: VariableDeVia } {
	const donde = `${u.donde}: ${comoSeEscribe(u)}`;
	const noDeclarado = {
		fallo: `${donde} no es un parámetro declarado ni una variable de contexto`
	};
	const parametro = (p: string) => ({ variable: { de: 'parametro', parametro: p } as const });
	const contexto = (nombre: Contexto) => ({ variable: { de: 'contexto', nombre } as const });
	const deObjetivo = (param: string, campo: string, exacto: boolean) => {
		if (!xTrampa.has(param))
			return Object.hasOwn(props, param)
				? { fallo: `${donde}: ${param} no es un parámetro con x-trampa` }
				: noDeclarado;
		return campo === (exacto ? 'direccion' : 'DIRECCION')
			? { variable: { de: 'objetivo-direccion', parametro: param } as const }
			: { variable: { de: 'objetivo', parametro: param, campo, exacto } as const };
	};
	const nonce = u.prueba
		? { variable: { de: 'nonce' } as const }
		: { fallo: `${donde} solo vale en comprobacion.prueba` };
	const secreto = (nombre: Secreto) =>
		u.forma !== 'texto' && u.donde.startsWith('carga.pasos[')
			? { variable: { de: 'secreto', nombre } as const }
			: { fallo: `${donde} es un secreto: solo vale en las órdenes de colocar` };
	if (u.forma === 'texto') {
		if (Object.hasOwn(props, u.nombre)) return parametro(u.nombre);
		const c = CONTEXTO.find((x) => x === u.nombre);
		if (c) return contexto(c);
		const k = SECRETOS.find((x) => x === u.nombre);
		if (k) return secreto(k);
		if (u.nombre === 'nonce') return nonce;
		const i = u.nombre.indexOf('.');
		return i > 0 ? deObjetivo(u.nombre.slice(0, i), u.nombre.slice(i + 1), true) : noDeclarado;
	}
	/* En sh los nombres van en mayúsculas: SD_OBJETIVO_PUERTOSSH es objetivo_puertoSsh. */
	const param =
		u.forma === 'ps'
			? Object.hasOwn(props, u.nombre)
				? u.nombre
				: undefined
			: Object.keys(props).find((p) => p.toUpperCase() === u.nombre);
	if (param !== undefined)
		return seguroEnOrden(props[param])
			? parametro(param)
			: {
					fallo: `${donde}: el parámetro ${param} va en una orden y no es numérico ni declara un enum o un pattern anclado (^…$)`
				};
	if (u.forma === 'ps') {
		const i = CONTEXTO_PS.indexOf(u.nombre);
		if (i >= 0) return contexto(CONTEXTO[i]);
		const k = SECRETOS.find((x) => x === u.nombre);
		if (k) return secreto(k);
		if (u.nombre === 'nonce') return nonce;
		const j = u.nombre.indexOf('_');
		return j > 0 ? deObjetivo(u.nombre.slice(0, j), u.nombre.slice(j + 1), true) : noDeclarado;
	}
	const i = CONTEXTO_SH.indexOf(u.nombre);
	if (i >= 0) return contexto(CONTEXTO[i]);
	const k = SECRETOS.find((x) => x.toUpperCase() === u.nombre);
	if (k) return secreto(k);
	if (u.nombre === 'NONCE') return nonce;
	const x = [...xTrampa].find((p) => u.nombre.startsWith(`${p.toUpperCase()}_`));
	return x ? deObjetivo(x, u.nombre.slice(x.length + 1), false) : noDeclarado;
}

/*
 * Los parámetros de texto con x-trampa: los que pueden apuntar a otra trampa
 * (regla 7). En un v2 el esquema garantiza su forma; se mira igual, porque el
 * esquema de v1 no mira los parámetros por dentro y un x-trampa: true no
 * puede hacer lanzar a nadie.
 */
function conXTrampa(props: Record<string, DefParametro>): Set<string> {
	return new Set(
		Object.keys(props).filter((p) => {
			const def = props[p];
			const x = typeof def === 'object' && def !== null ? def['x-trampa'] : undefined;
			return (
				def?.type === 'string' &&
				typeof x === 'object' &&
				x !== null &&
				Array.isArray((x as { modulos?: unknown }).modulos)
			);
		})
	);
}

/*
 * Las variables que usa una vía (§6.3), en el orden en que salen en sus pasos
 * de colocar, de retirar y de prueba y en sus marcas: es lo que lleva el
 * bloque de variables de los pasos generados (manual.ts). Una referencia que
 * no se resuelve sale en fallos, con el mismo texto que en validarHoneycosa.
 */
export function variablesDeVia(
	v: Via,
	esquema: EsquemaParametros
): { usos: UsoDeVia[]; fallos: string[] } {
	const props = esquema.properties as Record<string, DefParametro>;
	const xTrampa = conXTrampa(props);
	const { usos, fallos } = usosDe(v);
	const resueltos: UsoDeVia[] = [];
	for (const u of usos) {
		const r = resolver(u, props, xTrampa);
		if ('fallo' in r) fallos.push(r.fallo);
		else resueltos.push({ ...u, variable: r.variable });
	}
	return { usos: resueltos, fallos };
}

/*
 * Lo que propone x-aleatorio: una base y su sufijo al azar. El azar lo pone quien llama
 * (node:crypto en la consola): este paquete también corre en el navegador.
 */
export function valorAleatorio(xa: XAleatorio, azar: (hasta: number) => number): string {
	const alfabeto = [...ALFABETOS[xa.alfabeto ?? 'minusculas-digitos']];
	const sufijo = Array.from({ length: xa.sufijo }, () => alfabeto[azar(alfabeto.length)]);
	return xa.bases[azar(xa.bases.length)] + sufijo.join('');
}

/*
 * Regla 8: cada base con un sufijo de «sufijo» caracteres cumple el esquema
 * del parámetro, sea cual sea el carácter del alfabeto (se prueba con cada uno).
 */
function aleatoriosQueNoCumplen(nombre: string, cumple: Validador, xa: XAleatorio): string[] {
	const alfabeto = [...ALFABETOS[xa.alfabeto ?? 'minusculas-digitos']];
	return xa.bases.flatMap((base) => {
		const malo = alfabeto.map((c) => base + c.repeat(xa.sufijo)).find((v) => !cumple(v));
		return malo === undefined
			? []
			: [
					`parametros.${nombre}: x-aleatorio: la base ${base} con ${xa.sufijo} caracteres al azar no cumple el parámetro (p. ej. ${malo})`
				];
	});
}

function parametrosV2(props: Record<string, DefParametro>) {
	const xTrampa = new Set<string>();
	const fallos: string[] = [];
	for (const [nombre, def] of Object.entries(props)) {
		/* Regla 7. */
		if (def['x-trampa'] !== undefined) {
			if (def.type === 'string') xTrampa.add(nombre);
			else fallos.push(`parametros.${nombre}: x-trampa solo vale en un parámetro type: string`);
		}
		/*
		 * Un esquema que no compila (un pattern mal escrito, una palabra con un
		 * valor que no vale) es un error más: un manifiesto que pasa la lectura no
		 * puede hacer lanzar a validarParametros al dar de alta, ni a la regla 8.
		 */
		const cumple = compilarEsquema(def);
		if (typeof cumple !== 'function') {
			fallos.push(`parametros.${nombre}: el esquema no compila: ${cumple.error}`);
			continue;
		}
		/* Regla 8. */
		const xa = def['x-aleatorio'] as XAleatorio | undefined;
		if (xa === undefined) continue;
		if (def.type !== 'string')
			fallos.push(`parametros.${nombre}: x-aleatorio solo vale en un parámetro type: string`);
		else if (Object.hasOwn(def, 'default') && def.default !== '')
			/*
			 * Solo el vacío: es el valor de las trampas que ya estaban puestas cuando
			 * el módulo ganó el parámetro (las nuevas llevan el que propone la consola).
			 */
			fallos.push(
				`parametros.${nombre}: x-aleatorio solo admite default '' (la consola propone un valor distinto en cada trampa)`
			);
		else fallos.push(...aleatoriosQueNoCumplen(nombre, cumple, xa));
	}
	return { xTrampa, fallos };
}

function reglasDeVia(
	m: ManifiestoTrampaV2,
	v: Via,
	props: Record<string, DefParametro>,
	xTrampa: Set<string>
): string[] {
	const fallos: string[] = [];
	const fuente = v.senal?.fuente;
	/* Regla 2. */
	if (!fuente) fallos.push('una vía necesita señal (senal.fuente)');
	else if (
		(fuente.tipo === 'fichero' || fuente.tipo === 'registros') &&
		!(v.senal.eventos ?? m.senal.eventos)
	)
		fallos.push(
			`la fuente ${fuente.tipo} necesita un traductor (senal.eventos en la vía o en la raíz)`
		);
	/* Regla 7. */
	if (fuente?.tipo === 'trampa' && !xTrampa.has(fuente.trampa.slice(2, -1)))
		fallos.push(`senal.fuente.trampa: ${fuente.trampa} no es un parámetro con x-trampa`);
	if (v.ejecutor === 'manual@1') {
		/* Regla 3. */
		const carga = v.carga as CargaManual;
		if (fuente?.tipo === 'fichero')
			fallos.push(
				'manual@1 no admite la fuente fichero (nadie lee un fichero en un destino sin agente)'
			);
		if (v.retirada.tipo !== 'manual')
			fallos.push('manual@1 exige retirada manual con sus pasos (retirar no deja restos)');
		const todos = [
			...carga.pasos,
			...(v.retirada.tipo === 'manual' ? v.retirada.pasos : []),
			...(v.comprobacion?.prueba?.pasos ?? [])
		];
		if (
			carga.lenguaje === 'ninguno' &&
			todos.some((p) => p.orden !== undefined || p.comprobar !== undefined)
		)
			fallos.push('con lenguaje ninguno los pasos solo llevan texto (ni orden ni comprobar)');
	} else if (v.ejecutor === 'contenedor@1') {
		/* Regla 4 (la forma de la carga la dice el esquema) y regla 9. */
		const { contenedor } = v.carga as CargaContenedor;
		if (fuente && fuente.tipo !== 'fichero')
			fallos.push(
				'contenedor@1 exige la fuente fichero (el sensor lee los registros del contenedor)'
			);
		if (m.siembra.clase !== 'servicio')
			fallos.push(
				'contenedor@1 solo vale con siembra.clase servicio (el sensor la recibe como trampa de tipo contenedor)'
			);
		fallos.push(
			...[
				...puertosBajos(contenedor),
				...toqueRaro(contenedor),
				...parametrosDeContenedor(contenedor, props)
			].map((e) => `carga: ${e}`)
		);
	} else if (v.ejecutor === 'graph@1') {
		/* Regla 11 (D3): sube un fichero acuñado y lo quita él mismo. */
		if (m.siembra.clase !== 'fichero')
			fallos.push('graph@1 solo vale con siembra.clase fichero (sube el documento acuñado)');
		if (fuente && fuente.tipo !== 'rele' && fuente.tipo !== 'conector')
			fallos.push('graph@1 exige la fuente rele o conector (nadie lee un fichero en el tenant)');
		if (v.retirada.tipo !== 'automatica')
			fallos.push('graph@1 exige retirada automatica (borra lo que subió)');
	} else if (v.ejecutor === 'intune@1') {
		fallos.push(...reglasIntune(m, v, props));
	} else if (new TextEncoder().encode(JSON.stringify(v.carga)).length > 65536) {
		/* Un ejecutor que esta consola no conoce: su carga se guarda opaca. */
		fallos.push(`la carga de ${v.ejecutor} pasa de 64 KB`);
	}
	/* Regla 9: el traductor propio, como el de v1. */
	if (v.senal?.eventos)
		fallos.push(...fallosDeTraductor(v.senal.eventos).map((e) => `senal.eventos.${e}`));
	(v.requisitos ?? []).forEach((r, n) => {
		if (r.siFalta === 'descarta' && r.nivel === 'avisa')
			fallos.push(`requisitos[${n}] (${r.hecho}): siFalta: descarta solo vale con nivel: exige`);
	});
	/* Reglas 5 y 6. */
	const { usos, fallos: enCodigo } = usosDe(v);
	fallos.push(...enCodigo);
	for (const u of usos) {
		const r = resolver(u, props, xTrampa);
		if ('fallo' in r) fallos.push(r.fallo);
	}
	return fallos;
}

/*
 * Regla 12 (docs/diseno/intune.md): intune@1 reparte por Intune los pasos PowerShell de otra
 * vía de la misma trampa, que tiene que poder correr sola en un equipo sin nadie delante:
 * manual@1 en powershell, cada paso de colocar y de retirar con su orden, sin secretos (la
 * clave de un vigía no viaja en un script que guarda Intune) y con la URL de la baliza en
 * alguna orden de colocar (cada equipo le añade su nombre). La señal vuelve por el relé
 * (no hay sensor en el equipo) y retira la consola: cambia el script por el de limpieza.
 */
function reglasIntune(m: ManifiestoTrampaV2, v: Via, props: Record<string, DefParametro>) {
	const fallos: string[] = [];
	const carga = v.carga as CargaIntune;
	const fuente = v.senal?.fuente;
	if (m.siembra.clase !== 'token' && m.siembra.clase !== 'fichero')
		fallos.push('intune@1 solo vale con siembra.clase token o fichero (siembra una baliza)');
	if (fuente && fuente.tipo !== 'rele')
		fallos.push('intune@1 exige la fuente rele (en el equipo no hay sensor que lea nada)');
	if (v.retirada.tipo !== 'automatica')
		fallos.push('intune@1 exige retirada automatica (la consola manda el script de limpieza)');
	const esTexto = (p: string) => Object.hasOwn(props, p) && props[p]?.type === 'string';
	if (!esTexto(carga.grupo))
		fallos.push(`carga.grupo: ${carga.grupo} no es un parámetro de texto declarado`);
	for (const p of carga.perfil ?? [])
		if (!esTexto(p)) fallos.push(`carga.perfil: ${p} no es un parámetro de texto declarado`);
	if (carga.perfil?.length && carga.cuenta !== 'user')
		fallos.push('carga.perfil solo vale con cuenta user (system no tiene el perfil de nadie)');
	const otra = m.vias.find((x) => x.id === carga.via);
	if (!otra) {
		fallos.push(`carga.via: ${carga.via} no es una vía de esta trampa`);
		return fallos;
	}
	const manual = otra.carga as CargaManual;
	if (otra.ejecutor !== 'manual@1' || manual.lenguaje !== 'powershell') {
		fallos.push(`carga.via: ${carga.via} no es una vía manual@1 en powershell`);
		return fallos;
	}
	if (otra.retirada.tipo !== 'manual')
		fallos.push(`carga.via: ${carga.via} no tiene pasos de retirada (los de limpieza)`);
	const todos = [...manual.pasos, ...(otra.retirada.tipo === 'manual' ? otra.retirada.pasos : [])];
	if (todos.some((p) => p.orden === undefined))
		fallos.push(
			`carga.via: cada paso de ${carga.via} necesita su orden (en el equipo no hay nadie que lo haga a mano)`
		);
	const { usos } = usosDe(otra);
	if (usos.some((u) => SECRETOS.some((k) => k.toLowerCase() === u.nombre.toLowerCase())))
		fallos.push(`carga.via: ${carga.via} usa un secreto, que no viaja en un script de Intune`);
	if (!manual.pasos.some((p) => p.orden !== undefined && /\$sd\.baliza_url\b/i.test(p.orden)))
		fallos.push(
			`carga.via: ninguna orden de colocar de ${carga.via} usa $sd.baliza_url (cada equipo le añade su nombre)`
		);
	return fallos;
}

function reglasV2(m: ManifiestoTrampaV2): string[] {
	const props = m.parametros.properties as Record<string, DefParametro>;
	const { xTrampa, fallos } = parametrosV2(props);
	fallos.push(...fallosDeSegun(props));
	/* Regla 1: cada id, y cada «antes», señala una sola vía. */
	const duenas = new Map<string, Via>();
	for (const v of m.vias) {
		if (duenas.has(v.id)) fallos.push(`vias: el id ${v.id} se repite`);
		else duenas.set(v.id, v);
	}
	for (const v of m.vias)
		for (const a of v.antes ?? []) {
			const otra = duenas.get(a);
			if (otra) fallos.push(`vias (${v.id}): antes: ${a} ya señala la vía ${otra.id}`);
			else duenas.set(a, v);
		}
	m.vias.forEach((v, i) =>
		fallos.push(...reglasDeVia(m, v, props, xTrampa).map((e) => `vias[${i}] (${v.id}): ${e}`))
	);
	if (m.senal.eventos)
		fallos.push(...fallosDeTraductor(m.senal.eventos).map((e) => `senal.eventos.${e}`));
	return fallos;
}

/*
 * Un manifiesto de trampa, v1 o v2, como honeycosa (siempre la forma v2). Un
 * v1 se valida como siempre y se normaliza; un v2, con su esquema y las reglas
 * 1 a 9. Lo que un solo manifiesto no deja ver lo comprueban validarCatalogo
 * (referencias a otros módulos) y herramientas/vias-estables.ts (regla 10).
 */
export function validarHoneycosa(dato: unknown): Resultado<Honeycosa> {
	if ((dato as { version?: unknown } | null)?.version !== 2) {
		const t = validarTrampa(dato);
		return t.ok ? { ok: true, valor: normalizar(t.valor) } : t;
	}
	if (!comprobar.trampaV2(dato)) return { ok: false, errores: errores(comprobar.trampaV2) };
	const m = dato as ManifiestoTrampaV2;
	const fallos = reglasV2(m);
	if (fallos.length) return { ok: false, errores: fallos };
	return {
		ok: true,
		valor: { ...m, origen: 2, vias: m.vias.map((v) => ({ ...v, requisitos: v.requisitos ?? [] })) }
	};
}

export function leerHoneycosa(yaml: string): Resultado<Honeycosa> {
	const r = leerYaml(yaml);
	return r.ok ? validarHoneycosa(r.valor) : r;
}

function referenciasRotas(h: Honeycosa, porId: Map<string, Honeycosa>): string[] {
	/* En v1 no hay x-trampa ni pasos con ${objetivo.…}: nada apunta a otro módulo. */
	if (h.origen !== 2) return [];
	const props = h.parametros.properties as Record<string, DefParametro>;
	const xTrampa = conXTrampa(props);
	const modulosDe = (p: string) => (props[p]['x-trampa'] as { modulos: string[] }).modulos;
	const fallos: string[] = [];
	for (const p of xTrampa)
		for (const id of modulosDe(p))
			if (!porId.has(id))
				fallos.push(`parametros.${p}: x-trampa nombra ${id}, que no está en el catálogo`);
	h.vias.forEach((v, i) => {
		for (const u of usosDe(v).usos) {
			const r = resolver(u, props, xTrampa);
			if (!('variable' in r) || r.variable.de !== 'objetivo') continue;
			const objetivo = r.variable;
			const donde = `vias[${i}] (${v.id}): ${u.donde}: ${comoSeEscribe(u)}`;
			for (const id of modulosDe(objetivo.parametro)) {
				const otro = porId.get(id);
				if (!otro) continue;
				const suyos = otro.parametros.properties as Record<string, DefParametro>;
				const campo = objetivo.exacto
					? Object.hasOwn(suyos, objetivo.campo)
						? objetivo.campo
						: undefined
					: Object.keys(suyos).find((p) => p.toUpperCase() === objetivo.campo);
				if (campo === undefined)
					fallos.push(`${donde}: ${id} no tiene el parámetro ${objetivo.campo}`);
				else if (!seguroEnOrden(suyos[campo]))
					fallos.push(
						`${donde}: ${id}.${campo} no es numérico ni declara un enum o un pattern anclado (^…$)`
					);
			}
		}
	});
	return [...new Set(fallos)];
}

/*
 * Un módulo que hace lanzar la comprobación (lo que validarHoneycosa no dejaría
 * pasar, o un error nuestro) no entra, pero no tira el catálogo entero.
 */
function rotasSinLanzar(h: Honeycosa, porId: Map<string, Honeycosa>): string[] {
	try {
		return referenciasRotas(h, porId);
	} catch (e) {
		return [`no se puede comprobar contra el catálogo: ${(e as Error).message}`];
	}
}

/*
 * Regla 6 con el catálogo entero: cada ${objetivo.<parametro>} (o
 * $sd.objetivo_<parametro>, SD_OBJETIVO_<PARAMETRO>) nombra un parámetro que
 * existe en cada módulo de su x-trampa y que puede ir en una orden, y esos
 * módulos están en el catálogo. Un módulo con referencias rotas no entra, como
 * uno inválido, y tampoco los que apuntaban a él. Lo corren una prueba de CI
 * sobre modulos/trampas y la consola al cargar el catálogo.
 */
export function validarCatalogo(honeycosas: Honeycosa[]): {
	validas: Honeycosa[];
	errores: Record<string, string[]>;
} {
	const errores: Record<string, string[]> = {};
	let validas = honeycosas;
	for (;;) {
		const porId = new Map(validas.map((h) => [h.id, h]));
		const rotas = validas
			.map((h) => [h.id, rotasSinLanzar(h, porId)] as const)
			.filter(([, f]) => f.length);
		if (!rotas.length) return { validas, errores };
		for (const [id, f] of rotas) errores[id] = f;
		validas = validas.filter((h) => !Object.hasOwn(errores, h.id));
	}
}

export function leerRespuesta(yaml: string): Resultado<ManifiestoRespuesta> {
	const r = leerYaml(yaml);
	return r.ok ? validarRespuesta(r.valor) : r;
}

/* Módulo «prueba» (docs/diseno/simulador.md): todo lo cierra su esquema. */
export function validarPrueba(dato: unknown): Resultado<ManifiestoPrueba> {
	if (!comprobar.prueba(dato)) return { ok: false, errores: errores(comprobar.prueba) };
	return { ok: true, valor: dato as ManifiestoPrueba };
}

export function leerPrueba(yaml: string): Resultado<ManifiestoPrueba> {
	const r = leerYaml(yaml);
	return r.ok ? validarPrueba(r.valor) : r;
}

/*
 * Lo que el sensor entiende de una prueba (plan.Prueba): la consola lo manda en
 * el plan y el catálogo firmado lleva su huella. Sin textos: no cambian lo que hace.
 */
export function proyectarPrueba(m: ManifiestoPrueba): PruebaSensor {
	return {
		id: m.id,
		tipo: 'prueba',
		version: m.version,
		tecnica: m.tecnica.id,
		objetivo: m.objetivo,
		forma: m.forma,
		parametros: m.parametros
	};
}

/*
 * Los valores que llegan del formulario, contra el esquema de parámetros del
 * módulo. Un formulario solo manda texto: se convierte al tipo declarado y se
 * rellenan los valores por defecto. Lo que no esté declarado se rechaza.
 */
function nuevoAjvParametros() {
	const ajv = new Ajv2020({
		allErrors: true,
		strict: false,
		coerceTypes: true,
		useDefaults: true,
		removeAdditional: false,
		/*
		 * Cada pattern, sin retroceso (regex-lineal.ts): los manifiestos de partner los escribe
		 * un tercero y un ^(a+)+$ dejaba la consola sin CPU (C13). Uno que no se pueda recorrer
		 * así no compila y el manifiesto se rechaza.
		 */
		code: { regExp: regExpAjv }
	});
	addFormats.default(ajv);
	return ajv;
}
let ajvParametros = nuevoAjvParametros();

/*
 * Ajv no suelta nada de lo que compila: guarda cada esquema en su caché y sus
 * patrones y funciones en su ámbito, aunque se quite el esquema. Compilar en
 * cada llamada dejaba unos 20 KB por llamada para siempre, y plan() valida los
 * parámetros de cada trampa cada 10 s por sensor. Así que cada esquema distinto
 * se compila una sola vez, por su JSON (llega como un objeto nuevo en cada
 * lectura del catálogo). Con demasiados distintos se empieza con un Ajv nuevo,
 * que se lleva lo del anterior.
 */
type Validador = ReturnType<typeof ajvParametros.compile>;
type Compilado = Validador | { error: string };
const compilados = new Map<string, Compilado>();
/* De sobra para un catálogo entero (cada esquema y cada parámetro de un v2). */
const MAX_COMPILADOS = 2048;

function compilarEsquema(esquema: object): Compilado {
	const clave = JSON.stringify(esquema);
	const hecho = compilados.get(clave);
	if (hecho) return hecho;
	if (compilados.size >= MAX_COMPILADOS) {
		compilados.clear();
		ajvParametros = nuevoAjvParametros();
	}
	let c: Compilado;
	try {
		/* Una copia: el que llama puede cambiar su objeto después. */
		c = ajvParametros.compile(JSON.parse(clave));
	} catch (e) {
		c = { error: (e as Error).message };
	}
	compilados.set(clave, c);
	return c;
}

export function validarParametros(
	esquema: EsquemaParametros,
	valores: Record<string, unknown>
): Resultado<Record<string, unknown>> {
	const validar = compilarEsquema({ ...esquema, additionalProperties: false });
	/* Un v2 ya no llega aquí con un esquema que no compila (validarHoneycosa); un v1, como siempre. */
	if (typeof validar !== 'function') throw new Error(validar.error);
	const copia = structuredClone(conSegun(esquema, valores));
	return validar(copia)
		? { ok: true, valor: copia }
		: {
				ok: false,
				errores: (validar.errors ?? []).map((e) => {
					const p = e.params as { missingProperty?: string; additionalProperty?: string };
					if (p.additionalProperty)
						return `${p.additionalProperty}: the module does not declare this parameter`;
					const clave = e.instancePath.slice(1) || p.missingProperty || '/';
					const titulo =
						(esquema.properties[clave] as { title?: string } | undefined)?.title ?? clave;
					const motivo: Record<string, string> = {
						required: 'is required',
						pattern: 'does not have the expected format',
						minimum: `must be ${(e.params as { limit?: number }).limit} or more`,
						maximum: `must be ${(e.params as { limit?: number }).limit} or less`,
						enum: 'is not one of the options',
						type: 'is not of the expected type',
						maxLength: 'is too long'
					};
					return `${titulo}: ${motivo[e.keyword] ?? e.message}`;
				})
			};
}

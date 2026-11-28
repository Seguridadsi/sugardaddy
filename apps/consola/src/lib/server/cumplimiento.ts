/*
 * La cobertura de cumplimiento de ESTE nodo (Compliance en la consola): por
 * cada medida de ENS, NIS2 (y su Reglamento de Ejecución 2024/2690), ISO
 * 27001, DORA, D3FEND y Engage, qué trampas en marcha aportan, con qué
 * encaje, y las condiciones resueltas con los datos reales en vez de con un
 * condicional:
 *
 *  - «si envía los eventos a su SIEM»: hay una salida de SIEM activa (Sentinel,
 *    syslog, Elastic, Graylog o webhook), o no la hay.
 *  - «con la respuesta automática activada»: alguna regla activa con una
 *    respuesta en modo automático casa con esa trampa (sus trampas y entornos,
 *    igual que el motor de respuesta). Solo entonces se le suma lo de RESP.
 *  - «en un sensor expuesto a internet»: el entorno efectivo de la trampa
 *    (el suyo o el de su sensor) es «External» (perimetro-web).
 *  - Lo que depende de un procedimiento del cliente (documentar qué hace ante
 *    cada alerta, la recogida de pruebas) no se puede saber con datos: queda
 *    como «depende de usted» y no cuenta como apoyada.
 *
 * El mapeo es el del contrato (paquetes/contrato/src/cumplimiento.ts); aquí
 * no se inventa ninguna medida ni ningún código. Reglas de redacción de
 * docs/diseno/cumplimiento/marcos.md §7: «helps meet», «provides evidence
 * for», nunca «complies»; la base y cada refuerzo por separado.
 *
 * Puro: recibe lo que hay en marcha (cumplimiento-datos.ts lo lee de la base)
 * y devuelve la cobertura. Así se prueba sin base de datos.
 */
import {
	AVISO_DE_CUMPLIMIENTO,
	D3FEND_DE_LA_RESPUESTA,
	EXTRAS_POR_MODULO,
	MEDIDAS,
	NOMBRE_DEL_MARCO,
	NOMBRE_DEL_TIPO,
	POR_TIPO,
	SI_CUSTODIA,
	SI_PROCEDIMIENTO,
	SI_RESPUESTA,
	SI_SENSOR_DE_INTERNET,
	SI_SIEM,
	TIPOS_DE_TRAMPA,
	claveDeMedida,
	cumplimientoDe,
	nombreDeMedida,
	tiposDeModulo,
	type Encaje,
	type Marco,
	type OrigenDeModulo,
	type Texto,
	type TipoDeTrampa
} from '@sugardaddy/contrato/cumplimiento';

/* Una trampa desplegada que recibe (colocacion.ts, recibe()). */
export type TrampaEnMarcha = {
	id: string;
	nombre: string;
	modulo: string;
	/* El nombre del módulo en el catálogo («SSH server»), o su id si no está. */
	nombreModulo: string;
	clase: OrigenDeModulo;
	/* Su entorno efectivo es «External» (de cara a internet). */
	externa: boolean;
	/* Las reglas activas con respuesta automática que casan con ella. */
	reglasAutomaticas: string[];
	/* Evidencia del periodo: eventos reales (sin pruebas ni escáneres) y el último. */
	eventos: number;
	ultimo: Date | null;
};

/* Una respuesta en modo automático de alguna regla activa. */
export type RespuestaAutomatica = {
	modulo: string;
	nombre: string;
	reglas: string[];
	/* Evidencia del periodo: ejecuciones hechas y la última. */
	ejecutadas: number;
	ultima: Date | null;
};

export type SalidaSiem = { nombre: string; tipo: string };

export type EntradaCobertura = {
	trampas: TrampaEnMarcha[];
	respuestas: RespuestaAutomatica[];
	siem: SalidaSiem[];
	/* En Community no hay salidas ni motor de respuesta: lo dice la condición. */
	community: boolean;
};

/* Las salidas que son un SIEM o un colector de registros (salidas/canales). */
export const TIPOS_SIEM: Readonly<Record<string, string>> = {
	sentinel: 'Microsoft Sentinel',
	syslog: 'Syslog',
	'elastic-ecs': 'Elastic',
	'graylog-gelf': 'Graylog',
	webhook: 'Webhook'
};
export const esSalidaSiem = (tipo: string) => Object.hasOwn(TIPOS_SIEM, tipo);

/*
 * Cumplida: la condición se da con los datos de hoy. Falta: se podría dar,
 * pero no se da (no hay SIEM). Del cliente: depende de un procedimiento suyo,
 * que la consola no puede ver.
 */
export type EstadoCondicion = 'cumplida' | 'falta' | 'del-cliente';
export type CondicionResuelta = { texto: string; estado: EstadoCondicion; detalle: string };

export type Contribuyente = {
	tipo: 'trampa' | 'respuesta';
	id: string;
	nombre: string;
	modulo: string;
	nombreModulo: string;
	encaje: Encaje;
	aporta: string;
	condicion: CondicionResuelta | null;
	/* Evidencia: eventos de la trampa (o ejecuciones de la respuesta) y el último. */
	eventos: number;
	ultimo: Date | null;
};

/*
 * Apoyada: alguna aportación directa o parcial, sin condición o con la
 * condición cumplida. Condicional: solo con una condición que falta o que es
 * del cliente. Indirecta: solo aportaciones indirectas. Sin: nada en marcha.
 */
export type EstadoParte = 'apoyada' | 'condicional' | 'indirecta' | 'sin';

export type Parte = {
	/* null es la base de la medida. */
	refuerzo: string | null;
	nombreRefuerzo: string | null;
	/* Desde qué categoría se exige el refuerzo; null si no se exige en ninguna. */
	desde: string | null;
	estado: EstadoParte;
	contribuyentes: Contribuyente[];
	/* Qué la añadiría, si no está apoyada (del mapeo, sin prometer nada). */
	pista: string | null;
};

export type FilaMedida = {
	clave: string;
	marco: Marco;
	codigo: string;
	nombre: string;
	/* Nuestra traducción, si el nombre oficial va en otro idioma (el ENS). */
	glosa: string | null;
	aplica: string | null;
	fuente: string;
	estado: EstadoParte;
	partes: Parte[];
	/* La evidencia sumada de lo que la apoya. */
	eventos: number;
	ultimo: Date | null;
};

export type CoberturaMarco = {
	marco: Marco;
	nombre: string;
	filas: FilaMedida[];
	apoyadas: number;
	total: number;
};

/* Lo que se dice al lado de toda cobertura (marcos.md §7). */
export const AVISO = AVISO_DE_CUMPLIMIENTO.en;
export const NOTA_REGLAMENTO =
	'Implementing Regulation (EU) 2024/2690 applies only to DNS, TLD, cloud, data centre, CDN, managed service (MSP) and managed security service (MSSP) providers, online marketplaces, search engines, social networks and trust service providers. For any other organisation it is a good-practice reference.';
export const NOTA_ISO =
	'ISO/IEC 27001:2022 control titles have not been checked against the purchased standard.';

export const NOTA_NIS2 =
	'The NIS2 notification deadlines (art. 23.4) are partial: the decoys help gather the information for the 24-hour early warning and the 72-hour notification; they do not make the notification on time for you.';
/* La nota de cada marco que la lleva, para la pantalla y el informe. */
export const NOTAS: Readonly<Partial<Record<Marco, string>>> = {
	nis2: NOTA_NIS2,
	'reg-2024-2690': NOTA_REGLAMENTO,
	iso27001: NOTA_ISO
};

/* El nombre de un marco para la pantalla y el informe. */
export const nombreMarco = (m: Marco) => NOMBRE_DEL_MARCO[m].en;

/* Lo que puede llegar a aportarse a una parte, y quién lo daría. */
type Origen = { tipo: TipoDeTrampa } | { modulo: string } | { respuesta: string };
type Posible = { clave: string; refuerzo: string | null; encaje: Encaje; origenes: Origen[] };

const peso: Record<Encaje, number> = { directo: 0, parcial: 1, indirecto: 2 };
const claveParte = (clave: string, refuerzo: string | null | undefined) =>
	`${clave}|${refuerzo ?? ''}`;

/*
 * Todo lo que el mapeo puede aportar, por parte (medida y refuerzo): lo de cada
 * tipo de trampa, lo propio de algunos módulos y lo de las respuestas. Es el
 * universo contra el que se cuenta la cobertura: una medida que ninguna trampa
 * puede apoyar (inventariar, CPSTIC) no entra en la cuenta, es una obligación.
 */
export function posibles(): Map<string, Posible> {
	const mapa = new Map<string, Posible>();
	const sumar = (a: { clave: string; refuerzo?: string; encaje: Encaje }, origen: Origen): void => {
		const k = claveParte(a.clave, a.refuerzo);
		const ya = mapa.get(k);
		if (!ya) {
			mapa.set(k, {
				clave: a.clave,
				refuerzo: a.refuerzo ?? null,
				encaje: a.encaje,
				origenes: [origen]
			});
			return;
		}
		if (peso[a.encaje] < peso[ya.encaje]) ya.encaje = a.encaje;
		const igual = (o: Origen) => JSON.stringify(o) === JSON.stringify(origen);
		if (!ya.origenes.some(igual)) ya.origenes.push(origen);
	};
	for (const t of TIPOS_DE_TRAMPA) for (const a of POR_TIPO[t]) sumar(a, { tipo: t });
	for (const [m, lista] of Object.entries(EXTRAS_POR_MODULO))
		for (const a of lista) sumar(a, { modulo: m });
	for (const [m, clave] of Object.entries(D3FEND_DE_LA_RESPUESTA))
		sumar({ clave, encaje: 'directo' }, { respuesta: m });
	for (const a of cumplimientoDe('reportar-abuseipdb', 'respuesta'))
		sumar(a, { respuesta: 'reportar-abuseipdb' });
	return mapa;
}

/* «a», «a or b», «a, b or c». */
const oLista = (xs: string[]) =>
	xs.length < 2 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} or ${xs.at(-1)}`;

const ARTICULO: Record<TipoDeTrampa, string> = {
	SRV: 'a decoy service',
	CRED: 'a decoy credential or token',
	FICH: 'a decoy file with a beacon',
	AD: 'a decoy Active Directory or Entra object',
	NUBE: 'a decoy cloud resource',
	SENS: 'a decoy service on a sensor marked External',
	RESP: 'automatic response on an alert rule'
};

/*
 * Qué añadiría una parte que no está apoyada, en una frase. Sale del mapeo
 * (quién la puede dar) y no promete nada: «would add support», no «would
 * make you compliant».
 */
export function pistaDe(p: Posible, nombres: ReadonlyMap<string, string>): string {
	const quien = p.origenes.map((o) => {
		if ('tipo' in o) return ARTICULO[o.tipo];
		if ('modulo' in o) return `the ${nombres.get(o.modulo) ?? o.modulo} decoy`;
		return `the ${nombres.get(o.respuesta) ?? o.respuesta} automatic response`;
	});
	return `Deploying ${oLista([...new Set(quien)])} would add support for this.`;
}

/* La condición de una aportación, resuelta con los datos. */
function resolver(
	c: Texto | undefined,
	t: { reglas: string[] },
	e: EntradaCobertura
): CondicionResuelta | null {
	if (!c) return null;
	if (c.en === SI_SIEM.en) {
		if (e.siem.length > 0)
			return {
				texto: 'Events are forwarded to your SIEM',
				estado: 'cumplida',
				detalle: e.siem.map((s) => `${s.nombre} (${TIPOS_SIEM[s.tipo] ?? s.tipo})`).join(', ')
			};
		return {
			texto: 'Needs a SIEM output',
			estado: 'falta',
			detalle: e.community
				? 'SIEM outputs come with Sugardaddy Cloud.'
				: 'No SIEM output is active. Add one under Alerts & SIEM (Sentinel, syslog, Elastic, Graylog or webhook).'
		};
	}
	if (c.en === SI_SENSOR_DE_INTERNET.en)
		return {
			texto: 'On an internet-facing sensor',
			estado: 'cumplida',
			detalle: 'Its sensor or the honeypot itself is marked External.'
		};
	if (c.en === SI_RESPUESTA.en)
		return {
			texto: 'Automatic response is on',
			estado: 'cumplida',
			detalle: `Rule: ${t.reglas.join(', ')}`
		};
	if (c.en === SI_PROCEDIMIENTO.en || c.en === SI_CUSTODIA.en)
		return {
			texto: `Depends on you: ${c.en}`,
			estado: 'del-cliente',
			detalle: 'The console cannot check a procedure of yours.'
		};
	/* Una condición nueva del mapeo que aún no se sabe resolver: se queda como del cliente. */
	return { texto: `Depends on you: ${c.en}`, estado: 'del-cliente', detalle: '' };
}

const apoya = (c: Contribuyente) =>
	c.encaje !== 'indirecto' && (!c.condicion || c.condicion.estado === 'cumplida');

function estadoDe(cs: Contribuyente[]): EstadoParte {
	if (cs.some(apoya)) return 'apoyada';
	if (cs.some((c) => c.encaje !== 'indirecto')) return 'condicional';
	if (cs.some((c) => !c.condicion || c.condicion.estado === 'cumplida')) return 'indirecta';
	return cs.length > 0 ? 'condicional' : 'sin';
}
const ORDEN_ESTADO: Record<EstadoParte, number> = {
	apoyada: 0,
	condicional: 1,
	indirecta: 2,
	sin: 3
};

/* La cobertura entera, por marco, en el orden de MARCOS y, dentro, en el de MEDIDAS. */
export function cobertura(
	e: EntradaCobertura,
	nombres: ReadonlyMap<string, string> = new Map()
): CoberturaMarco[] {
	const universo = posibles();
	/* Lo que aporta cada cosa en marcha, por parte. */
	const porParte = new Map<string, Contribuyente[]>();
	const anotar = (k: string, c: Contribuyente) => {
		const lista = porParte.get(k) ?? [];
		lista.push(c);
		porParte.set(k, lista);
	};

	for (const t of e.trampas) {
		const conRespuesta = !e.community && t.reglasAutomaticas.length > 0;
		const lista = cumplimientoDe(t.modulo, t.clase, {
			sensorDeInternet: t.externa,
			respuesta: conRespuesta
		});
		for (const a of lista)
			anotar(claveParte(a.clave, a.refuerzo), {
				tipo: 'trampa',
				id: t.id,
				nombre: t.nombre,
				modulo: t.modulo,
				nombreModulo: t.nombreModulo,
				encaje: a.encaje,
				aporta: a.aporta.en,
				condicion: resolver(a.condicion, { reglas: t.reglasAutomaticas }, e),
				eventos: t.eventos,
				ultimo: t.ultimo
			});
	}
	if (!e.community)
		for (const r of e.respuestas)
			for (const a of cumplimientoDe(r.modulo, 'respuesta'))
				anotar(claveParte(a.clave, a.refuerzo), {
					tipo: 'respuesta',
					id: r.modulo,
					nombre: r.nombre,
					modulo: r.modulo,
					nombreModulo: r.nombre,
					encaje: a.encaje,
					aporta: a.aporta.en,
					condicion: resolver(a.condicion, { reglas: r.reglas }, e),
					eventos: r.ejecutadas,
					ultimo: r.ultima
				});

	const filas: FilaMedida[] = [];
	for (const m of MEDIDAS) {
		const clave = claveDeMedida(m);
		const partesPosibles = [...universo.values()].filter((p) => p.clave === clave);
		if (partesPosibles.length === 0) continue;
		/* La base primero; luego los refuerzos por su número (R1, R2… R10). */
		partesPosibles.sort(
			(x, y) =>
				Number(x.refuerzo !== null) - Number(y.refuerzo !== null) ||
				Number((x.refuerzo ?? 'R0').slice(1)) - Number((y.refuerzo ?? 'R0').slice(1))
		);
		const partes: Parte[] = partesPosibles.map((p) => {
			const contribuyentes = (porParte.get(claveParte(p.clave, p.refuerzo)) ?? []).sort(
				(x, y) =>
					Number(!apoya(x)) - Number(!apoya(y)) ||
					peso[x.encaje] - peso[y.encaje] ||
					x.nombre.localeCompare(y.nombre)
			);
			const estado = estadoDe(contribuyentes);
			const r = p.refuerzo ? m.refuerzos?.[p.refuerzo] : undefined;
			return {
				refuerzo: p.refuerzo,
				nombreRefuerzo: r?.nombre.en ?? null,
				desde: r?.desde ?? null,
				estado,
				contribuyentes,
				pista: estado === 'apoyada' ? null : pistaDe(p, nombres)
			};
		});
		const estado = partes.reduce<EstadoParte>(
			(mejor, p) => (ORDEN_ESTADO[p.estado] < ORDEN_ESTADO[mejor] ? p.estado : mejor),
			'sin'
		);
		/*
		 * La evidencia: lo que la apoya, cada trampa o respuesta una sola vez; si
		 * nada la apoya del todo, lo que le aporta algo.
		 */
		const todos = partes.flatMap((p) => p.contribuyentes);
		const vistos = new Map<string, Contribuyente>();
		for (const c of todos.some(apoya) ? todos.filter(apoya) : todos)
			vistos.set(`${c.tipo}:${c.id}`, c);
		const ultimo = [...vistos.values()].reduce<Date | null>(
			(u, c) => (c.ultimo && (!u || c.ultimo > u) ? c.ultimo : u),
			null
		);
		const { nombre, glosa } = nombreDeMedida(m, 'en');
		filas.push({
			clave,
			marco: m.marco,
			codigo: m.codigo,
			nombre,
			glosa,
			aplica: m.aplica ?? null,
			fuente: m.fuente,
			estado,
			partes,
			eventos: [...vistos.values()].reduce((n, c) => n + c.eventos, 0),
			ultimo
		});
	}

	const marcos = [...new Set(MEDIDAS.map((m) => m.marco))];
	return marcos
		.map((marco) => {
			const deEste = filas.filter((f) => f.marco === marco);
			return {
				marco,
				nombre: nombreMarco(marco),
				filas: deEste,
				apoyadas: deEste.filter((f) => f.estado === 'apoyada').length,
				total: deEste.length
			};
		})
		.filter((c) => c.total > 0);
}

/* «ENS: 9 of 14 measures a decoy can help with are supported now». */
export const resumenMarco = (c: CoberturaMarco) =>
	`${c.apoyadas} of ${c.total} measures that decoys can help with are supported by what is running now`;

export const NOMBRE_ESTADO: Record<EstadoParte, string> = {
	apoyada: 'Supported',
	condicional: 'Conditional',
	indirecta: 'Indirect only',
	sin: 'Not covered'
};

/* Los tipos de trampa, por si la pantalla los nombra. */
export const nombreTipo = (t: TipoDeTrampa) => NOMBRE_DEL_TIPO[t].en;

/* ---------------------------------------------------------------------------
 * Las obligaciones que crea la propia trampa (marcos.md §1.2, §2.3, §3 y §7.7)
 * ------------------------------------------------------------------------- */

export type Obligacion = {
	id: string;
	/* Las medidas que la piden, con su código y su nombre oficiales. */
	medidas: string[];
	titulo: string;
	texto: string;
	/* Lo que hay hoy en este nodo, en una frase. */
	estado: string;
	enlaces: { href: string; texto: string; recargar?: boolean }[];
};

/* Las trampas que son cuentas: las de AD o Entra y las credenciales cebo (op.acc.1). */
export const esCuenta = (t: Pick<TrampaEnMarcha, 'modulo' | 'clase'>) =>
	tiposDeModulo(t.modulo, t.clase).some((x) => x === 'AD' || x === 'CRED');

export const AVISO_EMPLEADOS =
	'Our network contains decoy systems, accounts and files that no one needs for their work. Any access to them is recorded and investigated as a possible security incident. If you come across one by mistake, tell the IT or security team. Decoys do not monitor your normal work.';

export function obligaciones(e: Pick<EntradaCobertura, 'trampas'>): Obligacion[] {
	const n = e.trampas.length;
	const cuentas = e.trampas.filter(esCuenta).length;
	const deTrampas = `${n} honeypot${n === 1 ? ' is' : 's are'} running on this node.`;
	const inventario = [
		{ href: '/decoys?tab=placements', texto: 'Placements (inventory)' },
		{ href: '/decoys/placements/csv', texto: 'Export the inventory as CSV', recargar: true }
	];
	return [
		{
			id: 'ens-op-exp-1',
			medidas: ['ENS op.exp.1 Inventario de activos (Asset inventory)'],
			titulo: 'List every decoy in your asset inventory',
			texto:
				'Decoys are assets of your organisation. ENS asks for an up-to-date inventory of the system’s assets: each decoy goes in it, with its owner, even though it serves no business purpose.',
			estado: deTrampas,
			enlaces: inventario
		},
		{
			id: 'reg-12-4',
			medidas: ['Implementing Regulation (EU) 2024/2690, 12.4 Asset inventory'],
			titulo: 'Keep decoys in the NIS2 asset inventory (MSP, MSSP and digital providers)',
			texto:
				'If the Implementing Regulation applies to you (managed service and managed security service providers, cloud, DNS, data centres and other digital providers), its asset inventory covers decoys too.',
			estado: deTrampas,
			enlaces: inventario
		},
		{
			id: 'iso-5-9',
			medidas: ['ISO/IEC 27001:2022 A.5.9 Inventory of information and other associated assets'],
			titulo: 'Add decoys to the ISO 27001 inventory of assets',
			texto:
				'Control 5.9 asks for an inventory of information and other associated assets, with owners. Decoys and the sensors that run them belong in it.',
			estado: deTrampas,
			enlaces: inventario
		},
		{
			id: 'ens-op-acc-1',
			medidas: ['ENS op.acc.1 Identificación (Identification)'],
			titulo: 'Document the decoy accounts as accounts of your organisation',
			texto:
				'Fake Active Directory, Entra and credential decoys are accounts too. Record each one as an account of the organisation, with its unique identifier and an owner, so they do not contradict op.acc.1.4. Keep where they are restricted to the people who need to know.',
			estado:
				cuentas === 0
					? 'No decoy account or credential is running right now.'
					: `${cuentas} decoy account${cuentas === 1 ? ' or credential is' : 's or credentials are'} running.`,
			enlaces: [{ href: '/decoys', texto: 'Honeypots' }, inventario[1]]
		},
		{
			id: 'aviso-empleados',
			medidas: ['ENS Art. 24 and GDPR: data minimisation and transparency'],
			titulo: 'Tell your staff that decoys exist, without saying where',
			texto:
				'What a decoy records (IP addresses, the user names typed, what was done) can include personal data. Tell employees that the network has decoys and that touching them is recorded, and keep what they capture only as long as you need it. A short notice you can adapt is below.',
			estado: 'The console cannot check this: it is up to you.',
			enlaces: []
		}
	];
}

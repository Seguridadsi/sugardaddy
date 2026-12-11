/*
 * A qué medidas y controles de cumplimiento ayuda cada trampa: ENS (RD
 * 311/2022), NIS2 (Directiva 2022/2555 y su Reglamento de Ejecución
 * 2024/2690), ISO/IEC 27001:2022 (Anexo A), DORA, MITRE D3FEND y MITRE Engage.
 *
 * La única fuente de los códigos y de los nombres es
 * docs/diseno/cumplimiento/marcos.md, verificada a mano contra el BOE, la API
 * de D3FEND y el repositorio de Engage. Aquí no se inventa ningún código:
 * cumplimiento.spec.ts busca cada uno, con su nombre y sus refuerzos, en la
 * fila de su tabla de marcos.md, y falla si no lo encuentra.
 *
 * La unidad del mapeo es el TIPO de trampa (las claves de marcos.md: SRV,
 * CRED, FICH, AD, NUBE, SENS y RESP), no cada módulo. El tipo sale solo de la
 * clase de siembra del manifiesto (servicio, fichero, token, identidad) o de
 * la familia (modulos/respuestas), y TIPOS_POR_MODULO corrige los que no
 * encajan con su clase (un usuario cebo de AD se siembra como token, pero es
 * AD). Así una trampa nueva hereda un mapeo sin tocar este fichero, y lo que
 * es propio de un módulo (la consola de copias y la continuidad de NIS2)
 * va en EXTRAS_POR_MODULO. Diseño: docs/diseno/cumplimiento/README.md.
 *
 * Reglas de redacción (marcos.md §7): «ayuda a cumplir» / «aporta evidencias
 * para», nunca «cumple»; la base y los refuerzos por separado; lo que depende
 * del cliente, con su condición. Los textos que ve el cliente van en inglés y
 * en castellano (la web pública es bilingüe).
 *
 * Puro: sin ficheros ni red. Lo usan el panel (la web pública) y la consola
 * (el informe para auditores). Nombra módulos por su id: en el panel solo se
 * importa desde el servidor, como los pictogramas (alguno delata de qué
 * honeypot sale la trampa).
 */

import type { ClaseSiembra } from './tipos.ts';

export type Texto = { es: string; en: string };

/* Los marcos, en el orden en que se enseñan. */
export const MARCOS = [
	'ens',
	'nis2',
	'reg-2024-2690',
	'iso27001',
	'dora',
	'd3fend',
	'engage'
] as const;
export type Marco = (typeof MARCOS)[number];

export const NOMBRE_DEL_MARCO: Record<Marco, Texto> = {
	ens: { es: 'ENS (Real Decreto 311/2022)', en: 'ENS (Royal Decree 311/2022)' },
	nis2: { es: 'NIS2 (Directiva (UE) 2022/2555)', en: 'NIS2 (Directive (EU) 2022/2555)' },
	'reg-2024-2690': {
		es: 'Reglamento de Ejecución (UE) 2024/2690',
		en: 'Implementing Regulation (EU) 2024/2690'
	},
	iso27001: { es: 'ISO/IEC 27001:2022, Anexo A', en: 'ISO/IEC 27001:2022, Annex A' },
	dora: { es: 'DORA (Reglamento (UE) 2022/2554)', en: 'DORA (Regulation (EU) 2022/2554)' },
	d3fend: { es: 'MITRE D3FEND', en: 'MITRE D3FEND' },
	engage: { es: 'MITRE Engage', en: 'MITRE Engage' }
};

/*
 * Los tipos de trampa de marcos.md: servicio señuelo, credencial o token
 * cebo, fichero con baliza, objetos de Active Directory o Entra, recursos de
 * la nube, sensor de internet y respuesta automática.
 */
export const TIPOS_DE_TRAMPA = ['SRV', 'CRED', 'FICH', 'AD', 'NUBE', 'SENS', 'RESP'] as const;
export type TipoDeTrampa = (typeof TIPOS_DE_TRAMPA)[number];

export const NOMBRE_DEL_TIPO: Record<TipoDeTrampa, Texto> = {
	SRV: { es: 'Servicio señuelo', en: 'Decoy service' },
	CRED: { es: 'Credencial o token cebo', en: 'Decoy credential or token' },
	FICH: { es: 'Fichero cebo con baliza', en: 'Decoy file with a beacon' },
	AD: {
		es: 'Objeto cebo de Active Directory o Entra',
		en: 'Decoy Active Directory or Entra object'
	},
	NUBE: { es: 'Recurso cebo en la nube', en: 'Decoy cloud resource' },
	SENS: { es: 'Sensor de internet', en: 'Internet-facing sensor' },
	RESP: { es: 'Respuesta automática', en: 'Automatic response' }
};

/*
 * El encaje de marcos.md: directo, la trampa da justo la evidencia que pide la
 * medida; parcial, a una parte; indirecto, solo alimenta otra medida.
 */
export type Encaje = 'directo' | 'parcial' | 'indirecto';
export const NOMBRE_DEL_ENCAJE: Record<Encaje, Texto> = {
	directo: { es: 'Directo', en: 'Direct' },
	parcial: { es: 'Parcial', en: 'Partial' },
	indirecto: { es: 'Indirecto', en: 'Indirect' }
};

/*
 * De dónde sale cada idioma del nombre: oficial (el texto de la norma, del
 * BOE o de MITRE), secundaria (una reproducción que hay que cotejar: Springlex
 * para el inglés de NIS2, NQA para ISO) o traduccion (nuestra, solo para
 * explicar: al enseñarla va siempre al lado del nombre oficial).
 */
export type FuenteDelNombre = 'oficial' | 'secundaria' | 'traduccion';

export type Refuerzo = {
	nombre: Texto;
	/* Desde qué categoría (o nivel) es obligatorio; null, si no lo es en ninguna. */
	desde: string | null;
};

export type Medida = {
	marco: Marco;
	/* El código tal como sale en marcos.md: «op.mon.1», «art. 21.2 b)», «8.16», «D3-DF». */
	codigo: string;
	nombre: Texto;
	fuenteDelNombre: { es: FuenteDelNombre; en: FuenteDelNombre };
	/* ENS: dónde se exige (por categoría o por nivel de una dimensión), como en el Anexo II. */
	aplica?: string;
	refuerzos?: Record<string, Refuerzo>;
	fuente: string;
	/* Dónde está en marcos.md: el apartado y el texto de la primera celda de su fila. */
	ref: { apartado: string; fila: string };
};

const BOE_ENS = 'https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191';
const BOE_NIS2 = 'https://www.boe.es/buscar/doc.php?id=DOUE-L-2022-81963';
const BOE_2690 = 'https://www.boe.es/doue/2024/2690/L00001-00034.pdf';
const ISO = 'https://www.iso.org/standard/27001';
const BOE_DORA = 'https://www.boe.es/buscar/doc.php?id=DOUE-L-2022-81962';
const ENGAGE = 'https://github.com/mitre/engage/blob/main/Data/json/activity_details.json';
const d3f = (nombre: string) =>
	`https://d3fend.mitre.org/technique/d3f:${nombre.replace(/ /g, '')}/`;

const ES_OFICIAL = { es: 'oficial', en: 'traduccion' } as const;
const ES_Y_EN = { es: 'oficial', en: 'secundaria' } as const;
const EN_OFICIAL = { es: 'traduccion', en: 'oficial' } as const;
const ISO_SIN_COTEJAR = { es: 'secundaria', en: 'secundaria' } as const;

const ens = (
	codigo: string,
	es: string,
	en: string,
	aplica: string,
	refuerzos?: Record<string, Refuerzo>
): Medida => ({
	marco: 'ens',
	codigo,
	nombre: { es, en },
	fuenteDelNombre: ES_OFICIAL,
	aplica,
	refuerzos,
	fuente: BOE_ENS,
	ref: { apartado: codigo.startsWith('Art.') ? '1.1' : '1.2', fila: codigo }
});
const r = (es: string, en: string, desde: string | null): Refuerzo => ({
	nombre: { es, en },
	desde
});

const nis2 = (
	codigo: string,
	apartado: string,
	fila: string,
	es: string,
	en: string,
	fuenteEn: FuenteDelNombre = 'secundaria'
): Medida => ({
	marco: 'nis2',
	codigo,
	nombre: { es, en },
	fuenteDelNombre: { es: 'oficial', en: fuenteEn },
	fuente: BOE_NIS2,
	ref: { apartado, fila }
});
const reg = (codigo: string, es: string, en: string): Medida => ({
	marco: 'reg-2024-2690',
	codigo,
	nombre: { es, en },
	fuenteDelNombre: ES_Y_EN,
	fuente: BOE_2690,
	ref: { apartado: '2.3', fila: codigo }
});
const iso = (codigo: string, en: string, es: string): Medida => ({
	marco: 'iso27001',
	codigo,
	nombre: { es, en },
	fuenteDelNombre: ISO_SIN_COTEJAR,
	fuente: ISO,
	ref: { apartado: '3', fila: codigo }
});
const dora = (codigo: string, fila: string, es: string, en: string): Medida => ({
	marco: 'dora',
	codigo,
	nombre: { es, en },
	fuenteDelNombre: ES_OFICIAL,
	fuente: BOE_DORA,
	ref: { apartado: '4', fila }
});
const defensa = (codigo: string, en: string, es: string): Medida => ({
	marco: 'd3fend',
	codigo,
	nombre: { es, en },
	fuenteDelNombre: EN_OFICIAL,
	fuente: d3f(en),
	ref: { apartado: '5', fila: codigo }
});
const engage = (codigo: string, en: string, es: string): Medida => ({
	marco: 'engage',
	codigo,
	nombre: { es, en },
	fuenteDelNombre: EN_OFICIAL,
	fuente: ENGAGE,
	ref: { apartado: '6', fila: codigo }
});

/*
 * El catálogo de medidas: todas las de marcos.md con alguna relación con las
 * trampas, también las que son una obligación o un requisito (inventariar las
 * trampas, CPSTIC), que no se mapean a ninguna trampa pero sí salen en las
 * páginas de cada marco y saldrán en el informe de la consola.
 */
export const MEDIDAS: readonly Medida[] = [
	/* ENS, articulado */
	ens(
		'Art. 8',
		'Prevención, detección, respuesta y conservación',
		'Prevention, detection, response and preservation',
		'Todas las categorías'
	),
	ens(
		'Art. 9',
		'Existencia de líneas de defensa',
		'Existence of lines of defence',
		'Todas las categorías'
	),
	ens(
		'Art. 10',
		'Vigilancia continua y reevaluación periódica',
		'Continuous monitoring and periodic reassessment',
		'Todas las categorías'
	),
	ens(
		'Art. 24',
		'Registro de actividad y detección de código dañino',
		'Activity logging and detection of malicious code',
		'Todas las categorías'
	),
	ens('Art. 25', 'Incidentes de seguridad', 'Security incidents', 'Todas las categorías'),
	/* ENS, Anexo II */
	ens(
		'op.mon.1',
		'Detección de intrusión',
		'Intrusion detection',
		'BÁSICA: aplica · MEDIA: + R1 · ALTA: + R1 + R2',
		{
			R1: r('detección basada en reglas', 'rule-based detection', 'MEDIA'),
			R2: r('procedimientos de respuesta', 'response procedures', 'ALTA'),
			R3: r('acciones predeterminadas', 'predefined actions', null)
		}
	),
	ens('op.mon.3', 'Vigilancia', 'Monitoring', 'BÁSICA: aplica · MEDIA: + R1 + R2 · ALTA: + R1…R6', {
		R1: r('correlación de eventos', 'event correlation', 'MEDIA'),
		R3: r('ciberamenazas avanzadas', 'advanced cyber threats', 'ALTA'),
		R4: r('observatorios digitales', 'digital observatories', 'ALTA')
	}),
	ens(
		'op.exp.7',
		'Gestión de incidentes',
		'Incident management',
		'BÁSICA: aplica · MEDIA: + R1 + R2 · ALTA: + R1 + R2 + R3',
		{
			R2: r('detección y respuesta', 'detection and response', 'MEDIA'),
			R3: r('reconfiguración dinámica', 'dynamic reconfiguration', 'ALTA'),
			R4: r('prevención y respuesta automática', 'automatic prevention and response', null)
		}
	),
	ens(
		'op.exp.9',
		'Registro de la gestión de incidentes',
		'Record of incident management',
		'BÁSICA, MEDIA y ALTA: aplica'
	),
	ens(
		'op.exp.8',
		'Registro de la actividad',
		'Activity logging',
		'Dimensión T: BAJO aplica · MEDIO + R1…R4 · ALTO + R1…R5',
		{
			R5: r(
				'revisión automática y correlación de eventos',
				'automatic review and event correlation',
				'ALTO (T)'
			)
		}
	),
	ens(
		'op.exp.6',
		'Protección frente a código dañino',
		'Protection against malicious code',
		'BÁSICA: aplica · MEDIA: + R1 + R2 · ALTA: + R1…R4'
	),
	ens(
		'op.mon.2',
		'Sistema de métricas',
		'Metrics system',
		'BÁSICA: aplica · MEDIA: + R1 + R2 · ALTA: + R1 + R2',
		{
			R1: r(
				'efectividad del sistema de gestión de incidentes',
				'effectiveness of the incident management system',
				'MEDIA'
			)
		}
	),
	ens(
		'op.pl.1',
		'Análisis de riesgos',
		'Risk analysis',
		'BÁSICA: aplica · MEDIA: + R1 · ALTA: + R2'
	),
	ens('mp.com.1', 'Perímetro seguro', 'Secure perimeter', 'BÁSICA, MEDIA y ALTA: aplica'),
	ens(
		'mp.com.4',
		'Separación de flujos de información en la red',
		'Separation of information flows on the network',
		'BÁSICA: n.a. · MEDIA: + [R1 o R2 o R3] · ALTA: + [R2 o R3] + R4'
	),
	ens('op.exp.1', 'Inventario de activos', 'Asset inventory', 'BÁSICA, MEDIA y ALTA: aplica'),
	ens(
		'op.acc.1',
		'Identificación',
		'Identification',
		'Dimensiones T y A: BAJO aplica · MEDIO + R1 · ALTO + R1'
	),
	ens(
		'op.pl.5',
		'Componentes certificados',
		'Certified components',
		'BÁSICA: n.a. · MEDIA y ALTA: aplica'
	),
	ens(
		'op.nub.1',
		'Protección de servicios en la nube',
		'Protection of cloud services',
		'BÁSICA: aplica · MEDIA: + R1 · ALTA: + R1 + R2'
	),

	/* NIS2, art. 21.2 */
	nis2(
		'art. 21.2 a)',
		'2.1',
		'a)',
		'las políticas de seguridad de los sistemas de información y análisis de riesgos',
		'policies on risk analysis and information system security'
	),
	nis2('art. 21.2 b)', '2.1', 'b)', 'la gestión de incidentes', 'incident handling'),
	nis2(
		'art. 21.2 c)',
		'2.1',
		'c)',
		'la continuidad de las actividades, como la gestión de copias de seguridad y la recuperación en caso de catástrofe, y la gestión de crisis',
		'business continuity, such as backup management and disaster recovery, and crisis management'
	),
	nis2(
		'art. 21.2 d)',
		'2.1',
		'd)',
		'la seguridad de la cadena de suministro, incluidos los aspectos de seguridad relativos a las relaciones entre cada entidad y sus proveedores o prestadores de servicios directos',
		'supply chain security, including security-related aspects concerning the relationships between each entity and its direct suppliers or service providers'
	),
	nis2(
		'art. 21.2 f)',
		'2.1',
		'f)',
		'las políticas y los procedimientos para evaluar la eficacia de las medidas para la gestión de riesgos de ciberseguridad',
		'policies and procedures to assess the effectiveness of cybersecurity risk-management measures'
	),
	nis2(
		'art. 21.2 i)',
		'2.1',
		'i)',
		'la seguridad de los recursos humanos, las políticas de control de acceso y la gestión de activos',
		'human resources security, access control policies and asset management'
	),
	/* NIS2, art. 23.4: los plazos de notificación */
	nis2('art. 23.4 a)', '2.2', '23.4 a)', 'alerta temprana', 'early warning', 'traduccion'),
	nis2(
		'art. 23.4 b)',
		'2.2',
		'23.4 b)',
		'notificación del incidente',
		'incident notification',
		'traduccion'
	),
	nis2('art. 23.4 c)', '2.2', '23.4 c)', 'informe intermedio', 'intermediate report', 'traduccion'),
	nis2('art. 23.4 d)', '2.2', '23.4 d)', 'informe final', 'final report', 'traduccion'),
	nis2(
		'art. 29',
		'2.2',
		'Art. 29',
		'Mecanismos de intercambio de información sobre ciberseguridad',
		'Cybersecurity information-sharing arrangements',
		'traduccion'
	),
	nis2(
		'art. 30',
		'2.2',
		'Art. 30',
		'Notificación voluntaria de información pertinente',
		'Voluntary notification of relevant information',
		'traduccion'
	),

	/* Reglamento de Ejecución (UE) 2024/2690, Anexo */
	reg('3.1', 'Política de gestión de incidentes', 'Incident handling policy'),
	reg('3.2', 'Supervisión y registro', 'Monitoring and logging'),
	reg('3.4', 'Evaluación y clasificación de sucesos', 'Event assessment and classification'),
	reg('3.5', 'Respuesta ante incidentes', 'Incident response'),
	reg('3.6', 'Revisiones posteriores al incidente', 'Post-incident reviews'),
	reg('6.7', 'Seguridad de las redes', 'Network security'),
	reg('6.8', 'Segmentación de la red', 'Network segmentation'),
	reg(
		'6.9',
		'Protección frente a los programas informáticos maliciosos y no autorizados',
		'Protection against malicious and unauthorised software'
	),
	reg(
		'7',
		'Orientaciones y procedimientos para evaluar la eficacia de las medidas de gestión de riesgos de ciberseguridad',
		'Policies and procedures to assess the effectiveness of cybersecurity risk-management measures'
	),
	reg('12.4', 'Inventario de activos', 'Asset inventory'),

	/* ISO/IEC 27001:2022, Anexo A: títulos sin cotejar con la norma (marcos.md §3) */
	iso('5.7', 'Threat intelligence', 'Inteligencia sobre amenazas'),
	iso(
		'5.9',
		'Inventory of information and other associated assets',
		'Inventario de información y otros activos asociados'
	),
	iso(
		'5.24',
		'Information security incident management planning and preparation',
		'Planificación y preparación de la gestión de incidentes de seguridad de la información'
	),
	iso(
		'5.25',
		'Assessment and decision on information security events',
		'Evaluación y decisión sobre eventos de seguridad de la información'
	),
	iso(
		'5.26',
		'Response to information security incidents',
		'Respuesta a los incidentes de seguridad de la información'
	),
	iso(
		'5.27',
		'Learning from information security incidents',
		'Aprender de los incidentes de seguridad de la información'
	),
	iso('5.28', 'Collection of evidence', 'Recogida de pruebas'),
	iso(
		'6.8',
		'Information security event reporting',
		'Informes de eventos de seguridad de la información'
	),
	iso('8.7', 'Protection against malware', 'Protección contra el malware'),
	iso('8.12', 'Data leakage prevention', 'Prevención de la fuga de datos'),
	iso('8.15', 'Logging', 'Registro'),
	iso('8.16', 'Monitoring activities', 'Actividades de seguimiento'),
	iso('8.20', 'Networks security', 'Seguridad de las redes'),
	iso('8.22', 'Segregation of networks', 'Segregación de redes'),

	/* DORA */
	dora('art. 9.4 b)', '9.4 b)', 'Protección y prevención', 'Protection and prevention'),
	dora('art. 10', '10', 'Detección', 'Detection'),
	dora('art. 13', '13', 'Aprendizaje y evolución', 'Learning and evolving'),
	dora(
		'art. 17',
		'17',
		'Proceso de gestión de incidentes relacionados con las TIC',
		'ICT-related incident management process'
	),
	dora(
		'art. 19',
		'19',
		'Notificación de los incidentes graves relacionados con las TIC y notificación voluntaria de las ciberamenazas importantes',
		'Reporting of major ICT-related incidents and voluntary notification of significant cyber threats'
	),

	/* MITRE D3FEND 1.6.0 */
	defensa('D3-DE', 'Decoy Environment', 'Entorno señuelo'),
	defensa('D3-CHN', 'Connected Honeynet', 'Honeynet conectada'),
	defensa('D3-IHN', 'Integrated Honeynet', 'Honeynet integrada'),
	defensa('D3-SHN', 'Standalone Honeynet', 'Honeynet aislada'),
	defensa('D3-DO', 'Decoy Object', 'Objeto señuelo'),
	defensa('D3-DF', 'Decoy File', 'Fichero señuelo'),
	defensa('D3-DNR', 'Decoy Network Resource', 'Recurso de red señuelo'),
	defensa('D3-DP', 'Decoy Persona', 'Identidad señuelo'),
	defensa('D3-DST', 'Decoy Session Token', 'Token de sesión señuelo'),
	defensa('D3-DUC', 'Decoy User Credential', 'Credencial de usuario señuelo'),
	defensa('D3-ITF', 'Inbound Traffic Filtering', 'Filtrado del tráfico entrante'),
	defensa('D3-NTF', 'Network Traffic Filtering', 'Filtrado del tráfico de red'),
	defensa('D3-AL', 'Account Locking', 'Bloqueo de cuenta'),
	defensa('D3-CR', 'Credential Revocation', 'Revocación de credenciales'),

	/* MITRE Engage 1.0 */
	engage('EAC0005', 'Lures', 'Cebos'),
	engage('EAC0002', 'Network Monitoring', 'Vigilancia de la red'),
	engage('EAC0003', 'System Activity Monitoring', 'Vigilancia de la actividad del sistema'),
	engage('EAC0004', 'Network Analysis', 'Análisis de la red'),
	engage('EAC0011', 'Pocket Litter', 'Migas creíbles'),
	engage('EAC0012', 'Personas', 'Identidades ficticias'),
	engage('EAC0006', 'Application Diversity', 'Diversidad de aplicaciones'),
	engage('EAC0022', 'Artifact Diversity', 'Diversidad de artefactos'),
	engage('EAC0016', 'Network Manipulation', 'Manipulación de la red'),
	engage('EAC0020', 'Isolation', 'Aislamiento'),
	engage('SAC0004', 'Cyber Threat Intelligence', 'Inteligencia de ciberamenazas')
];

/* La clave de una medida: el marco y su código (el «6.8» de ISO no es el del reglamento). */
export const claveDeMedida = (m: Pick<Medida, 'marco' | 'codigo'>) => `${m.marco}:${m.codigo}`;
const POR_CLAVE = new Map(MEDIDAS.map((m) => [claveDeMedida(m), m]));
export const medida = (clave: string): Medida | undefined => POR_CLAVE.get(clave);

/*
 * Lo que una trampa aporta a una medida: a su base o a uno de sus refuerzos,
 * con su encaje, una línea de qué aporta y, si depende del cliente, su
 * condición («si envía los eventos a su SIEM»).
 */
export type Aportacion = {
	clave: string;
	refuerzo?: string;
	encaje: Encaje;
	aporta: Texto;
	condicion?: Texto;
};

export const SI_SIEM: Texto = {
	es: 'si envía los eventos a su SIEM',
	en: 'if you forward the events to your SIEM'
};
export const SI_PROCEDIMIENTO: Texto = {
	es: 'si documenta qué hace ante cada alerta',
	en: 'if you document what you do on each alert'
};
export const SI_CUSTODIA: Texto = {
	es: 'si su procedimiento de recogida de pruebas lo incluye',
	en: 'if your evidence-collection procedure covers it'
};
/* Lo que aporta una trampa cuando está en un sensor expuesto a internet (SENS). */
export const SI_SENSOR_DE_INTERNET: Texto = {
	es: 'en un sensor expuesto a internet',
	en: 'on an internet-facing sensor'
};
/* Lo que aporta cuando la alerta dispara una respuesta automática (RESP). */
export const SI_RESPUESTA: Texto = {
	es: 'con la respuesta automática activada',
	en: 'with automatic response switched on'
};

const ap = (
	clave: string,
	encaje: Encaje,
	en: string,
	es: string,
	extra: { refuerzo?: string; condicion?: Texto } = {}
): Aportacion => ({ clave, encaje, aporta: { es, en }, ...extra });

/* Lo que aporta toda trampa que detecta (SRV, CRED, FICH, AD y NUBE). */
const DETECCION: Aportacion[] = [
	ap(
		'ens:op.mon.1',
		'directo',
		'Any interaction with the decoy is an intrusion alert.',
		'Cualquier interacción con la trampa es una alerta de intrusión.'
	),
	ap(
		'ens:op.mon.1',
		'directo',
		'It alerts on a fixed rule: touching it is the rule.',
		'Avisa con una regla fija: tocarla es la regla.',
		{ refuerzo: 'R1' }
	),
	ap(
		'ens:op.mon.1',
		'parcial',
		'Each alert can be tied to a documented response.',
		'Cada alerta se puede atar a una respuesta documentada.',
		{ refuerzo: 'R2', condicion: SI_PROCEDIMIENTO }
	),
	ap(
		'ens:op.mon.3',
		'parcial',
		'Its events feed the automatic collection of security events.',
		'Sus eventos alimentan la recogida automática de eventos de seguridad.'
	),
	ap(
		'ens:op.mon.3',
		'parcial',
		'Its events can be correlated with the rest of your logs.',
		'Sus eventos se pueden correlacionar con el resto de sus registros.',
		{ refuerzo: 'R1', condicion: SI_SIEM }
	),
	ap(
		'ens:op.mon.3',
		'parcial',
		'It reveals anomalous behaviour and lateral movement.',
		'Revela comportamientos anómalos y movimiento lateral.',
		{ refuerzo: 'R3' }
	),
	ap(
		'ens:op.exp.7',
		'directo',
		'It reports the security event, classified and escalated.',
		'Informa del evento de seguridad, clasificado y escalado.'
	),
	ap(
		'ens:op.exp.7',
		'parcial',
		'It collects the evidence of what the intruder did.',
		'Recoge las evidencias de lo que hizo el intruso.',
		{ refuerzo: 'R2' }
	),
	ap(
		'ens:op.exp.9',
		'parcial',
		'It records each trigger with its time, source and actions.',
		'Registra cada disparo con su hora, su origen y sus acciones.'
	),
	ap(
		'ens:op.mon.2',
		'parcial',
		'It measures the time from trigger to alert and to closing.',
		'Mide el tiempo desde el disparo hasta el aviso y hasta el cierre.',
		{ refuerzo: 'R1' }
	),

	ap(
		'nis2:art. 21.2 b)',
		'directo',
		'Early detection, classification, evidence and containment.',
		'Detección temprana, clasificación, evidencias y contención.'
	),
	ap(
		'nis2:art. 21.2 f)',
		'parcial',
		'A test trigger checks that the alert arrives and is answered.',
		'Un disparo de prueba comprueba que el aviso llega y se responde.'
	),
	ap(
		'nis2:art. 23.4 a)',
		'parcial',
		'It gives the exact time and the source for the 24-hour early warning.',
		'Da la hora exacta y el origen para la alerta temprana de 24 horas.'
	),
	ap(
		'nis2:art. 23.4 b)',
		'parcial',
		'It gives indicators of compromise for the 72-hour notification.',
		'Da indicadores de compromiso para la notificación de 72 horas.'
	),

	ap(
		'reg-2024-2690:3.1',
		'parcial',
		'It helps with detection, analysis and containment.',
		'Ayuda a la detección, el análisis y la contención.'
	),
	ap(
		'reg-2024-2690:3.4',
		'parcial',
		'Each alert arrives classified, with its logs.',
		'Cada alerta llega clasificada, con sus registros.'
	),
	ap(
		'reg-2024-2690:3.6',
		'parcial',
		'Timeline and techniques seen, to find the underlying cause.',
		'Cronología y técnicas observadas, para hallar la causa subyacente.'
	),
	ap(
		'reg-2024-2690:7',
		'parcial',
		'Test triggers are a way to measure that detection works.',
		'Los disparos de prueba son una forma de medir que la detección funciona.'
	),

	ap(
		'iso27001:5.24',
		'parcial',
		'Predefined alerts and rules, ready before an incident.',
		'Alertas y reglas predefinidas, listas antes de un incidente.'
	),
	ap(
		'iso27001:5.25',
		'directo',
		'Events with very few false positives make the decision easy.',
		'Eventos con muy pocos falsos positivos, que facilitan decidir.'
	),
	ap(
		'iso27001:6.8',
		'parcial',
		'It reports each event automatically.',
		'Notifica cada evento de forma automática.'
	),
	ap(
		'iso27001:8.16',
		'directo',
		'It watches for anomalous behaviour: nobody should touch it.',
		'Vigila comportamientos anómalos: nadie debería tocarla.'
	),

	ap(
		'dora:art. 10',
		'directo',
		'A mechanism that detects anomalous activity quickly, with alert thresholds.',
		'Un mecanismo que detecta rápido la actividad anómala, con umbrales de alerta.'
	),
	ap(
		'dora:art. 17',
		'parcial',
		'An early-warning indicator for the incident process.',
		'Un indicador de alerta temprana para el proceso de incidentes.'
	),
	ap(
		'dora:art. 19',
		'parcial',
		'Indicators of compromise and timeline for the reports.',
		'Indicadores de compromiso y cronología para las notificaciones.'
	),

	ap(
		'engage:EAC0005',
		'directo',
		'A lure only an intruder would touch.',
		'Un cebo que solo tocaría un intruso.'
	)
];

/* Lo que aporta la supervisión y el registro (3.2 del reglamento, 8.15 de ISO, op.exp.8). */
const REGISTRO: Aportacion[] = [
	ap(
		'ens:op.exp.8',
		'parcial',
		'Audit records with date, time, source, type and result.',
		'Registros de auditoría con fecha, hora, origen, tipo y resultado.'
	),
	ap(
		'reg-2024-2690:3.2',
		'directo',
		'A tool that detects events that may be incidents, with very few false positives.',
		'Una herramienta que detecta sucesos que pueden ser incidentes, con muy pocos falsos positivos.'
	),
	ap(
		'iso27001:8.15',
		'parcial',
		'Activity logs of the decoy.',
		'Registros de actividad de la trampa.'
	)
];

const PRUEBAS: Aportacion = ap(
	'iso27001:5.28',
	'parcial',
	'A time-stamped record of what the intruder did.',
	'Un registro con sello de tiempo de lo que hizo el intruso.',
	{ condicion: SI_CUSTODIA }
);

/*
 * El mapeo por tipo. Cada lista dice lo que aporta una trampa de ese tipo,
 * con los tipos de cada fila de las tablas de marcos.md («Tipos»).
 */
export const POR_TIPO: Record<TipoDeTrampa, Aportacion[]> = {
	SRV: [
		...DETECCION,
		...REGISTRO,
		PRUEBAS,
		ap(
			'ens:op.exp.6',
			'indirecto',
			'It can capture the samples and behaviour an attacker leaves.',
			'Puede capturar las muestras y el comportamiento que deja un atacante.'
		),
		ap(
			'ens:op.pl.1',
			'indirecto',
			'Real triggers tell you which threats are most likely.',
			'Los disparos reales dicen qué amenazas son más probables.'
		),
		ap(
			'ens:mp.com.4',
			'indirecto',
			'A decoy in a segment shows who crosses between segments.',
			'Una trampa en un segmento enseña quién cruza de un segmento a otro.'
		),
		ap(
			'nis2:art. 21.2 a)',
			'indirecto',
			'Real triggers feed the risk analysis.',
			'Los disparos reales alimentan el análisis de riesgos.'
		),
		ap(
			'reg-2024-2690:6.8',
			'indirecto',
			'A decoy per zone reveals access between zones.',
			'Una trampa por zona revela los accesos entre zonas.'
		),
		ap(
			'reg-2024-2690:6.9',
			'indirecto',
			'It helps detect malicious software; it does not replace your EDR.',
			'Ayuda a detectar software malicioso; no sustituye a su EDR.'
		),
		ap(
			'iso27001:5.7',
			'directo',
			'Its own threat intelligence: IPs, tools and techniques.',
			'Inteligencia de amenazas propia: IP, herramientas y técnicas.'
		),
		ap(
			'iso27001:5.27',
			'parcial',
			'The attacker techniques seen on the decoy.',
			'Las técnicas del atacante observadas en la trampa.'
		),
		ap(
			'iso27001:8.7',
			'indirecto',
			'Only indirectly: it may see the malware an attacker brings.',
			'Solo de forma indirecta: puede ver el malware que trae un atacante.'
		),
		ap('iso27001:8.22', 'indirecto', 'A decoy per segment.', 'Una trampa por segmento.'),
		ap(
			'dora:art. 13',
			'parcial',
			'It gathers information on cyber threats and incidents.',
			'Recoge información sobre ciberamenazas e incidentes.'
		),
		ap(
			'd3fend:D3-DE',
			'directo',
			'A host that exists only to deceive an attacker.',
			'Un equipo que solo existe para engañar al atacante.'
		),
		ap(
			'd3fend:D3-DNR',
			'directo',
			'A network resource deployed to deceive.',
			'Un recurso de red desplegado para engañar.'
		),
		ap(
			'engage:EAC0002',
			'directo',
			'It watches the traffic that reaches it.',
			'Vigila el tráfico que le llega.'
		),
		ap(
			'engage:EAC0006',
			'parcial',
			'One more application or service for the attacker to find.',
			'Una aplicación o un servicio más que el atacante encuentra.'
		)
	],
	CRED: [
		...DETECCION,
		...REGISTRO,
		PRUEBAS,
		ap(
			'nis2:art. 21.2 d)',
			'indirecto',
			'A decoy credential given to a supplier reveals a leak on its side.',
			'Una credencial cebo entregada a un proveedor revela una fuga por su lado.'
		),
		ap(
			'nis2:art. 21.2 i)',
			'parcial',
			'It detects the use of stolen credentials.',
			'Detecta el uso de credenciales robadas.'
		),
		ap(
			'iso27001:8.12',
			'parcial',
			'It detects the leak; it does not prevent it.',
			'Detecta la fuga; no la previene.'
		),
		ap(
			'd3fend:D3-DO',
			'directo',
			'An object created to deceive.',
			'Un objeto creado para engañar.'
		),
		ap(
			'd3fend:D3-DUC',
			'directo',
			'A credential created to deceive.',
			'Una credencial creada para engañar.'
		),
		ap(
			'engage:EAC0011',
			'parcial',
			'A credible breadcrumb that supports the deception.',
			'Una miga creíble que sostiene el engaño.'
		)
	],
	FICH: [
		...DETECCION,
		ap(
			'reg-2024-2690:3.2',
			'directo',
			'A tool that detects events that may be incidents, with very few false positives.',
			'Una herramienta que detecta sucesos que pueden ser incidentes, con muy pocos falsos positivos.'
		),
		PRUEBAS,
		ap(
			'nis2:art. 21.2 d)',
			'indirecto',
			'A decoy file shared with a supplier reveals a leak on its side.',
			'Un fichero cebo compartido con un proveedor revela una fuga por su lado.'
		),
		ap(
			'iso27001:8.12',
			'parcial',
			'Its beacon detects the exfiltration; it does not prevent it.',
			'Su baliza detecta la exfiltración; no la previene.'
		),
		ap('d3fend:D3-DF', 'directo', 'A file created to deceive.', 'Un fichero creado para engañar.'),
		ap(
			'engage:EAC0022',
			'parcial',
			'One more believable artifact on the system.',
			'Un artefacto creíble más en el sistema.'
		)
	],
	AD: [
		...DETECCION,
		...REGISTRO,
		ap(
			'ens:mp.com.4',
			'indirecto',
			'Its use from another segment shows who crosses between segments.',
			'Su uso desde otro segmento enseña quién cruza de uno a otro.'
		),
		ap(
			'nis2:art. 21.2 i)',
			'parcial',
			'It detects the use of stolen directory credentials.',
			'Detecta el uso de credenciales robadas del directorio.'
		),
		ap(
			'iso27001:8.22',
			'indirecto',
			'Its use reveals movement between segments.',
			'Su uso revela movimiento entre segmentos.'
		),
		ap(
			'd3fend:D3-DO',
			'directo',
			'A directory object created to deceive.',
			'Un objeto del directorio creado para engañar.'
		),
		ap(
			'd3fend:D3-DUC',
			'directo',
			'A directory account created to deceive.',
			'Una cuenta del directorio creada para engañar.'
		),
		ap(
			'engage:EAC0012',
			'parcial',
			'A fictitious user in the directory.',
			'Un usuario ficticio en el directorio.'
		)
	],
	NUBE: [
		...DETECCION,
		...REGISTRO,
		ap(
			'iso27001:8.12',
			'parcial',
			'It detects the leak of the cloud key; it does not prevent it.',
			'Detecta la fuga de la clave de la nube; no la previene.'
		),
		ap(
			'd3fend:D3-DNR',
			'directo',
			'A cloud resource deployed to deceive.',
			'Un recurso de la nube desplegado para engañar.'
		),
		ap('d3fend:D3-DO', 'directo', 'An object created to deceive.', 'Un objeto creado para engañar.')
	],
	SENS: [
		ap(
			'ens:op.mon.3',
			'parcial',
			'It helps detect threat indicators as a digital observatory.',
			'Ayuda a detectar indicadores de amenaza como observatorio digital.',
			{ refuerzo: 'R4' }
		),
		ap(
			'ens:op.pl.1',
			'indirecto',
			'It tells you which threats are most likely.',
			'Dice qué amenazas son más probables.'
		),
		ap(
			'nis2:art. 21.2 a)',
			'indirecto',
			'Its data feeds the risk analysis.',
			'Sus datos alimentan el análisis de riesgos.'
		),
		ap(
			'nis2:art. 29',
			'indirecto',
			'Its intelligence can be shared, for example over MISP.',
			'Su inteligencia se puede compartir, por ejemplo por MISP.'
		),
		ap(
			'iso27001:5.7',
			'directo',
			'Its own threat intelligence: IPs, tools and techniques.',
			'Inteligencia de amenazas propia: IP, herramientas y técnicas.'
		),
		ap(
			'iso27001:5.27',
			'parcial',
			'The attacker techniques seen from the internet.',
			'Las técnicas del atacante observadas desde internet.'
		),
		ap(
			'dora:art. 13',
			'parcial',
			'It gathers information on cyber threats.',
			'Recoge información sobre ciberamenazas.'
		),
		ap(
			'd3fend:D3-SHN',
			'directo',
			'A decoy not connected to your production systems.',
			'Una trampa sin conexión con sus sistemas de producción.'
		),
		ap(
			'engage:SAC0004',
			'parcial',
			'Actionable knowledge about adversaries.',
			'Conocimiento aprovechable sobre los adversarios.'
		),
		ap(
			'engage:EAC0004',
			'parcial',
			'Analysis of the traffic it receives.',
			'Análisis del tráfico que recibe.'
		)
	],
	RESP: [
		ap(
			'ens:op.mon.1',
			'directo',
			'A predefined action on each alert.',
			'Una acción predeterminada ante cada alerta.',
			{ refuerzo: 'R3' }
		),
		ap(
			'ens:op.exp.7',
			'directo',
			'It changes firewall rules or access lists on the alert.',
			'Cambia reglas del cortafuegos o listas de acceso ante la alerta.',
			{ refuerzo: 'R3' }
		),
		ap(
			'ens:op.exp.7',
			'directo',
			'Automatic response to the incident.',
			'Respuesta automática al incidente.',
			{ refuerzo: 'R4' }
		),
		ap(
			'ens:op.exp.8',
			'parcial',
			'An automatic response to the events.',
			'Una respuesta automática ante los eventos.',
			{ refuerzo: 'R5' }
		),
		ap(
			'ens:mp.com.1',
			'indirecto',
			'It uses your existing perimeter to block.',
			'Usa su perímetro existente para bloquear.'
		),
		ap('nis2:art. 21.2 b)', 'directo', 'Containment of the incident.', 'Contención del incidente.'),
		ap(
			'reg-2024-2690:3.5',
			'directo',
			'Containment so the incident does not spread, and a record of it.',
			'Contención para que el incidente no se propague, y su registro.'
		),
		ap(
			'reg-2024-2690:6.7',
			'indirecto',
			'It protects the network from the threat it saw.',
			'Protege la red de la amenaza que vio.'
		),
		ap('iso27001:5.26', 'directo', 'Automatic containment.', 'Contención automática.'),
		ap(
			'iso27001:8.20',
			'parcial',
			'Automatic blocking on your network devices.',
			'Bloqueo automático en sus equipos de red.'
		),
		ap(
			'dora:art. 9.4 b)',
			'directo',
			'An automated mechanism to isolate what is affected.',
			'Un mecanismo automatizado para aislar lo afectado.'
		),
		ap(
			'engage:EAC0016',
			'parcial',
			'It changes the network to cut the attacker off.',
			'Cambia la red para cortar al atacante.'
		),
		ap('engage:EAC0020', 'parcial', 'It contains the activity.', 'Contiene la actividad.')
	]
};

/*
 * Los módulos cuya clase de siembra no dice su tipo. Un usuario cebo de AD se
 * siembra como token, pero es AD; un almacén S3 es un servicio, y además
 * nube. Lo que no está aquí sale de tipoPorClase.
 */
export const TIPOS_POR_MODULO: Record<string, TipoDeTrampa[]> = {
	/* Active Directory y Entra */
	'usuario-ad-cebo': ['AD'],
	'kerberoast-cebo': ['AD', 'CRED'],
	'laps-cebo': ['AD', 'CRED'],
	'sysvol-cebo': ['AD', 'CRED'],
	'controlador-dominio': ['SRV', 'AD'],
	'certificados-ad': ['SRV', 'AD'],
	/* La nube */
	'aws-clave-cebo': ['NUBE', 'CRED'],
	'azure-spn-cebo': ['NUBE', 'CRED'],
	'app-saml': ['NUBE', 'AD'],
	'almacen-s3': ['SRV', 'NUBE'],
	/* Ficheros que se siembran como token (la baliza va en la URL del fichero) */
	'carpeta-cebo': ['FICH'],
	'centinela-ransomware': ['FICH'],
	'fichero-tecnico-cebo': ['FICH'],
	'paquete-cifrado-cebo': ['FICH'],
	'contexto-ia-cebo': ['FICH', 'CRED'],
	'mcp-config-cebo': ['FICH', 'CRED'],
	'clave-llm-cebo': ['FICH', 'CRED'],
	'documento-rag-cebo': ['FICH', 'CRED'],
	'keepass-cebo': ['FICH', 'CRED'],
	'volcado-mysql': ['FICH', 'CRED']
};

/* Lo propio de un módulo, que no comparte su tipo. */
export const EXTRAS_POR_MODULO: Record<string, Aportacion[]> = {
	'consola-copias': [
		ap(
			'nis2:art. 21.2 c)',
			'indirecto',
			'It warns of attacks aimed at the backups.',
			'Avisa de los ataques dirigidos a las copias de seguridad.'
		)
	],
	'cookie-sesion-cebo': [
		ap(
			'd3fend:D3-DST',
			'directo',
			'A session token created to deceive.',
			'Un token de sesión creado para engañar.'
		)
	],
	'usuario-ad-cebo': [
		ap(
			'd3fend:D3-DP',
			'directo',
			'A fake identity with a believable history.',
			'Una identidad falsa con una historia creíble.'
		)
	],
	'kerberoast-cebo': [
		ap(
			'd3fend:D3-DNR',
			'directo',
			'A fake service principal name in the directory.',
			'Un nombre de servicio (SPN) falso en el directorio.'
		)
	]
};

/*
 * Las respuestas (modulos/respuestas): todas son RESP, y la técnica de
 * D3FEND depende de lo que hagan. La que no está aquí no lleva ninguna.
 */
export const D3FEND_DE_LA_RESPUESTA: Record<string, string> = {
	'bloquear-ip': 'd3fend:D3-ITF',
	'bloquear-ip-azure': 'd3fend:D3-ITF',
	'bloquear-ip-cloudflare': 'd3fend:D3-ITF',
	'bloquear-ip-entra': 'd3fend:D3-ITF',
	'bloquear-ip-sophos': 'd3fend:D3-ITF',
	'bloquear-cuenta': 'd3fend:D3-AL',
	'bloquear-dns': 'd3fend:D3-NTF',
	'bloquear-dns-nextdns': 'd3fend:D3-NTF',
	'bloquear-dns-umbrella': 'd3fend:D3-NTF',
	'bloquear-dominio': 'd3fend:D3-NTF',
	'aislar-equipo': 'd3fend:D3-NTF',
	'indicador-defender': 'd3fend:D3-NTF',
	'cortar-host': 'd3fend:D3-NTF'
};

/*
 * Una respuesta que no contiene, sino que comparte (reportar la IP a
 * AbuseIPDB): no aporta a la contención, solo al intercambio de información.
 */
const SOLO_COMPARTE = new Set(['reportar-abuseipdb']);
const COMPARTIR: Aportacion[] = [
	ap(
		'nis2:art. 29',
		'indirecto',
		'It shares the attacker IP with an external list.',
		'Comparte la IP del atacante con una lista externa.'
	),
	ap(
		'iso27001:5.7',
		'indirecto',
		'It contributes the attacker IP to shared threat intelligence.',
		'Aporta la IP del atacante a una inteligencia de amenazas compartida.'
	)
];

/* De dónde sale una honeycosa: su clase de siembra, o la familia de las respuestas. */
export type OrigenDeModulo = ClaseSiembra | 'respuesta';

/* El tipo por la clase de siembra: un servicio es SRV; un fichero, FICH; un token o una identidad, CRED. */
export function tipoPorClase(clase: OrigenDeModulo): TipoDeTrampa {
	switch (clase) {
		case 'servicio':
			return 'SRV';
		case 'fichero':
			return 'FICH';
		case 'respuesta':
			return 'RESP';
		default:
			return 'CRED';
	}
}

/* Los tipos de un módulo: los de TIPOS_POR_MODULO o, si no está, el de su clase. */
export function tiposDeModulo(modulo: string, clase: OrigenDeModulo): TipoDeTrampa[] {
	if (clase === 'respuesta') return ['RESP'];
	return Object.hasOwn(TIPOS_POR_MODULO, modulo) ? TIPOS_POR_MODULO[modulo] : [tipoPorClase(clase)];
}

export type OpcionesDeCumplimiento = {
	/* Sumar lo del sensor de internet, con su condición (SI_SENSOR_DE_INTERNET). Solo a los servicios. */
	sensorDeInternet?: boolean;
	/* Sumar lo de la respuesta automática, con su condición (SI_RESPUESTA). */
	respuesta?: boolean;
};

/* Una aportación con su medida al lado, lista para pintar. */
export type AportacionResuelta = Aportacion & { medida: Medida };

/*
 * Lo que aporta un módulo: lo de sus tipos y lo suyo propio, sin repetir la
 * misma medida y refuerzo (si dos tipos la dan, gana el primero que la da con
 * el encaje más fuerte). Con las opciones, también lo que aporta en un sensor
 * de internet o con la respuesta automática, cada cosa con su condición.
 */
export function cumplimientoDe(
	modulo: string,
	clase: OrigenDeModulo,
	opciones: OpcionesDeCumplimiento = {}
): AportacionResuelta[] {
	const tipos = tiposDeModulo(modulo, clase);
	const lista: Aportacion[] = [];
	if (clase === 'respuesta') {
		if (SOLO_COMPARTE.has(modulo)) lista.push(...COMPARTIR);
		else {
			lista.push(...POR_TIPO.RESP);
			if (Object.hasOwn(D3FEND_DE_LA_RESPUESTA, modulo)) {
				const clave = D3FEND_DE_LA_RESPUESTA[modulo];
				lista.push(ap(clave, 'directo', 'The response it applies.', 'La respuesta que aplica.'));
			}
		}
	} else {
		for (const t of tipos) lista.push(...POR_TIPO[t]);
		if (Object.hasOwn(EXTRAS_POR_MODULO, modulo)) lista.push(...EXTRAS_POR_MODULO[modulo]);
		if (opciones.sensorDeInternet && tipos.includes('SRV'))
			lista.push(...POR_TIPO.SENS.map((a) => ({ ...a, condicion: SI_SENSOR_DE_INTERNET })));
		if (opciones.respuesta)
			lista.push(...POR_TIPO.RESP.map((a) => ({ ...a, condicion: SI_RESPUESTA })));
	}
	const peso: Record<Encaje, number> = { directo: 0, parcial: 1, indirecto: 2 };
	const elegidas = new Map<string, Aportacion>();
	for (const a of lista) {
		const k = `${a.clave}|${a.refuerzo ?? ''}`;
		const ya = elegidas.get(k);
		/* Una sin condición gana a la misma con condición; si no, el encaje más fuerte. */
		const mejor =
			!ya ||
			(ya.condicion && !a.condicion) ||
			(!!ya.condicion === !!a.condicion && peso[a.encaje] < peso[ya.encaje]);
		if (mejor) elegidas.set(k, a);
	}
	return [...elegidas.values()].map((a) => {
		const m = medida(a.clave);
		if (!m) throw new Error(`cumplimiento: no existe la medida ${a.clave}`);
		return { ...a, medida: m };
	});
}

/* Por marco, en el orden de MARCOS y, dentro, en el de MEDIDAS (la base antes que sus refuerzos). */
export function porMarco(
	lista: AportacionResuelta[]
): { marco: Marco; aportaciones: AportacionResuelta[] }[] {
	const orden = new Map(MEDIDAS.map((m, i) => [claveDeMedida(m), i]));
	return MARCOS.flatMap((marco) => {
		const aportaciones = lista
			.filter((a) => a.medida.marco === marco)
			.sort(
				(x, y) =>
					(orden.get(x.clave) ?? 0) - (orden.get(y.clave) ?? 0) ||
					(x.refuerzo ?? '').localeCompare(y.refuerzo ?? '') ||
					Number(!!x.condicion) - Number(!!y.condicion)
			);
		return aportaciones.length > 0 ? [{ marco, aportaciones }] : [];
	});
}

/*
 * El nombre de una medida en un idioma: el de ese idioma si es oficial o de
 * una fuente secundaria; si es traducción nuestra, el oficial, y la
 * traducción aparte (glosa) para explicarlo.
 */
export function nombreDeMedida(
	m: Medida,
	idioma: 'es' | 'en'
): { nombre: string; glosa: string | null } {
	if (m.fuenteDelNombre[idioma] !== 'traduccion') return { nombre: m.nombre[idioma], glosa: null };
	const otro = idioma === 'es' ? 'en' : 'es';
	return { nombre: m.nombre[otro], glosa: m.nombre[idioma] };
}

/* El aviso que acompaña siempre a una lista de medidas (marcos.md §7, reglas 1 y 6). */
export const AVISO_DE_CUMPLIMIENTO: Texto = {
	en: 'Helps meet these requirements and provides evidence for them; it does not by itself certify compliance. Compliance belongs to the organization, with its processes, and is confirmed by an audit. A decoy adds a line of defence; it does not replace your IDS, EDR, SIEM or penetration tests.',
	es: 'Ayuda a cumplir estas medidas y aporta evidencias para ellas; por sí sola no certifica el cumplimiento. El cumplimiento es de la organización, con sus procesos, y lo confirma una auditoría. Una trampa añade una línea de defensa; no sustituye a su IDS, su EDR, su SIEM ni a las pruebas de intrusión.'
};

// SPDX-License-Identifier: AGPL-3.0-only
import type { Hechos } from './capacidades.ts';
import type { ContextoElector, Destino } from './elector.ts';
import { motivo, type Motivo } from './motivos.ts';
import { puertosPublicados, type Puerto } from './puertos.ts';
import type { CargaContenedor, Fuente, IdEjecutor, Requisito, TipoDestino, Via } from './tipos.ts';

/*
 * Los ejecutores (docs/diseno/modulo-despliegue.md §6): las pocas maneras de
 * poner una honeycosa, escritas una vez. Son código, cambian poco y van
 * versionados como nombre@N (escala.md, principio 4): una vía cuyo ejecutor no
 * está aquí sale descartada con ejecutor.desconocido, sin invalidar el
 * manifiesto. Puro: sin ficheros, red ni reloj.
 */

/* Orden de preferencia del elector: agente < conector < manual. */
export type ClaseEjecutor = 'agente' | 'conector' | 'manual';

export interface Ejecutor {
	id: IdEjecutor;
	/* El nombre de una vía que no trae el suyo. */
	nombre: string;
	clase: ClaseEjecutor;
	/* Dónde se ejecuta: en el agente del destino o en la propia consola. */
	corre: 'agente' | 'consola';
	/* Tipos de destino donde vale, si la vía no dice otros. */
	destinos: TipoDestino[];
	/* Fuentes de señal que admite. */
	fuentes: Fuente['tipo'][];
	/* Se suman a los de cada vía (antes que ellos). */
	requisitos: Requisito[];
	/* «Parar» tiene sentido. */
	pausable: boolean;
	retirada: 'automatica' | 'confirmada';
	/*
	 * Comprobaciones propias de la carga (imagen, puertos…), con los parámetros
	 * de la trampa. Puras. En modo sondeo el elector pasa a aviso lo que es de
	 * puertos (puertos.*): con otro puerto, la vía valdría.
	 */
	comprobar?: (
		v: Via,
		p: Record<string, unknown>,
		d: Destino,
		c: ContextoElector
	) => { motivos: Motivo[]; avisos: Motivo[] };
}

/* Una lista de textos de los hechos, o vacía si no está o no es una lista. */
function lista(hechos: Hechos, clave: string): string[] {
	const v = Object.hasOwn(hechos, clave) ? hechos[clave]?.valor : undefined;
	return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
}

/* Un digest en ceros: la imagen aún no se ha publicado (la dejan así los módulos nuevos). */
const SIN_PUBLICAR = /@sha256:0{64}$/;

/* Dos trampas comparten dirección si alguna de las dos se publica en todas, o en la misma. */
function mismaDireccion(a: string | null | undefined, b: string | null | undefined) {
	return !a || !b || a === b;
}

/*
 * Las direcciones de la máquina en las que estos puertos no los tiene ya otra
 * trampa del destino: las que se pueden elegir para publicarla en una sola.
 * Vacía si el sensor no sabe hacerlo (sensor.escuchaPorTrampa) o no ha contado
 * sus direcciones.
 */
export function direccionesLibres(
	puertos: Puerto[],
	hechos: Hechos,
	otras: ContextoElector['trampasDelDestino']
): string[] {
	if (hechos['sensor.escuchaPorTrampa']?.valor !== true) return [];
	return lista(hechos, 'red.direcciones').filter(
		(ip) =>
			!otras.some(
				(o) =>
					mismaDireccion(ip, o.escucha) &&
					o.puertos.some((y) =>
						puertos.some((x) => x.puerto === y.puerto && x.protocolo === y.protocolo)
					)
			)
	);
}

/*
 * Para cada puerto que el cliente puede cambiar (el que sale de un parámetro)
 * y que choca hoy (reservado, ocupado en la máquina o de otra trampa), uno
 * libre que sirva: el mismo número sumado 8000 si es bajo (443 → 8443,
 * 53 → 8053) o el siguiente si no, y de ahí hacia arriba hasta dar con uno que
 * ninguna otra trampa del destino, el sensor ni la consola usen. Con muchas
 * trampas en una IP (hipervisor con el 443 reservado) la consola propone en
 * vez de dejar adivinar. Puro.
 */
export function puertosLibres(
	carga: Pick<CargaContenedor, 'contenedor'>,
	p: Record<string, unknown>,
	d: Destino,
	c: ContextoElector
): Record<string, number> {
	const reservados = lista(d.hechos, 'puertos.reservados');
	const ocupados = lista(d.hechos, 'puertos.ocupados');
	const publicados = puertosPublicados(carga, p);
	const propios = new Set(publicados.map((x) => `${x.protocolo}/${x.puerto}`));
	const tomado = (proto: string, puerto: number) =>
		reservados.includes(`${proto}/${puerto}`) ||
		ocupados.includes(`${proto}/${puerto}`) ||
		c.trampasDelDestino.some(
			(o) =>
				mismaDireccion(c.escucha, o.escucha) &&
				o.puertos.some((y) => y.puerto === puerto && y.protocolo === proto)
		);
	const porParametro = new Map<string, Puerto[]>();
	for (const x of publicados)
		if (x.parametro) porParametro.set(x.parametro, [...(porParametro.get(x.parametro) ?? []), x]);
	const nuevos: Record<string, number> = {};
	for (const [parametro, suyos] of porParametro) {
		if (!suyos.some((x) => tomado(x.protocolo, x.puerto))) continue;
		const base = suyos[0].puerto;
		for (let n = base < 1024 ? base + 8000 : base + 1; n < 65536; n++) {
			if (
				suyos.every((x) => !tomado(x.protocolo, n) && !propios.has(`${x.protocolo}/${n}`)) &&
				!Object.values(nuevos).includes(n)
			) {
				nuevos[parametro] = n;
				break;
			}
		}
	}
	return nuevos;
}

/*
 * Lo que hoy hacen plan() y choquesDePuertos() en la consola, con código:
 * imagen sin publicar, imagen privada para un sensor sin credencial y choques
 * de puertos con el destino, con la consola y con otras trampas.
 */
function comprobarContenedor(
	v: Via,
	p: Record<string, unknown>,
	d: Destino,
	c: ContextoElector
): { motivos: Motivo[]; avisos: Motivo[] } {
	const { contenedor } = v.carga as CargaContenedor;
	const motivos: Motivo[] = [];
	if (SIN_PUBLICAR.test(contenedor.imagen)) motivos.push(motivo('carga.imagen-sin-publicar'));
	/* Sin el hecho (sensor que no lo dice) se manda, como hoy con la cabecera. */
	const privado = Object.hasOwn(d.hechos, 'registro.privado')
		? d.hechos['registro.privado']?.valor
		: undefined;
	if (!contenedor.imagenPublica && privado === false) motivos.push(motivo('carga.sin-credencial'));
	const reservados = lista(d.hechos, 'puertos.reservados');
	const ocupados = lista(d.hechos, 'puertos.ocupados');
	const publicados = puertosPublicados({ contenedor }, p);
	const direcciones = lista(d.hechos, 'red.direcciones');
	const porDireccion = d.hechos['sensor.escuchaPorTrampa']?.valor === true;
	if (c.escucha) {
		if (!porDireccion) motivos.push(motivo('puertos.direccion-sin-soporte', { destino: d.nombre }));
		else if (!direcciones.includes(c.escucha))
			motivos.push(motivo('puertos.direccion-ajena', { direccion: c.escucha, destino: d.nombre }));
	}
	/*
	 * Sin elegir aún (el paso «¿dónde?»): las otras trampas no estorban si queda
	 * alguna dirección de la máquina con esos puertos libres; se elige en el formulario.
	 */
	const cabeEnAlguna =
		c.escucha === undefined &&
		direccionesLibres(publicados, d.hechos, c.trampasDelDestino).length > 0;
	const libres = puertosLibres({ contenedor }, p, d, c);
	const otro = (x: Puerto) =>
		x.parametro && libres[x.parametro] !== undefined
			? { remedio: `Port ${libres[x.parametro]} is free on this target: try it.` }
			: {};
	for (const x of publicados) {
		const clave = `${x.protocolo}/${x.puerto}`;
		const datos = { puerto: x.puerto, proto: x.protocolo.toUpperCase(), destino: d.nombre };
		if (reservados.includes(clave))
			motivos.push(motivo('puertos.reservado', datos, { valor: clave, ...otro(x) }));
		if (ocupados.includes(clave))
			motivos.push(motivo('puertos.ocupado', datos, { valor: clave, ...otro(x) }));
		if (cabeEnAlguna) continue;
		for (const o of c.trampasDelDestino)
			if (
				mismaDireccion(c.escucha, o.escucha) &&
				o.puertos.some((y) => y.puerto === x.puerto && y.protocolo === x.protocolo)
			)
				motivos.push(
					motivo(
						'puertos.otra-trampa',
						{ ...datos, nombre: o.nombre },
						{ valor: clave, ...otro(x) }
					)
				);
	}
	return { motivos, avisos: [] };
}

const TODOS: TipoDestino[] = [
	'maquina',
	'fileserver',
	'web',
	'paas-web',
	'hosting',
	'dominio',
	'tenant',
	'saas',
	'otro'
];

function congelar<T>(x: T): T {
	if (typeof x === 'object' && x !== null && !Object.isFrozen(x)) {
		Object.freeze(x);
		Object.values(x).forEach(congelar);
	}
	return x;
}

/* Los que conoce esta consola (§6.2 y §6.3). */
export const EJECUTORES: Readonly<Record<string, Ejecutor>> = congelar({
	/*
	 * El de hoy: la trampa corre en un contenedor del sensor de esa máquina, y
	 * el sensor recibe la proyección v1 de la vía. Exige Docker con root y la
	 * IP real del atacante (despliegue-y-control: «la trampa tiene que ver la
	 * IP real»). Los sensores 0.12 y 0.13 no dicen nada de su motor: sin dato,
	 * no se descarta (siFalta: ignora), para que sigan recibiendo sus trampas.
	 */
	'contenedor@1': {
		id: 'contenedor@1',
		nombre: 'On a sensor',
		clase: 'agente',
		corre: 'agente',
		destinos: ['maquina', 'fileserver', 'web'],
		fuentes: ['fichero'],
		requisitos: [
			{
				hecho: 'motor.modo',
				en: ['rootful'],
				siFalta: 'ignora',
				motivo:
					'Docker Desktop, Docker inside WSL, and rootless Docker or Podman do not expose the attacker IP.',
				remedio:
					'Put the sensor on a Linux machine with rootful Docker or in the Hyper-V or VMware appliance.'
			},
			{
				hecho: 'motor.arquitectura',
				en: ['amd64'],
				siFalta: 'ignora',
				motivo: 'Honeypot images exist only for amd64.'
			},
			{
				/* Aún no ha llegado nada: hace falta una trampa puesta para saberlo. */
				hecho: 'red.ipOrigenReal',
				igual: true,
				siFalta: 'ignora',
				motivo: 'The honeypots on this machine see the container engine IP, not the attacker IP.',
				remedio:
					'If you have only tested from the machine itself, test one of its honeypots from another computer ("Test"): the warning clears with the first outside IP. Otherwise, check that Docker has iptables enabled.'
			},
			{
				hecho: 'motor.codigo',
				presente: false,
				nivel: 'avisa',
				motivo:
					'The container engine is failing right now; the honeypot will wait until it recovers.'
			}
		],
		pausable: true,
		retirada: 'automatica',
		comprobar: comprobarContenedor
	},
	/*
	 * Pasos que genera la consola para ese destino y que ejecuta el cliente
	 * (manual.ts, paso 4). Nadie lee un fichero en un destino sin agente: la
	 * señal vuelve por otra trampa, por registros, por el relé o por un
	 * conector. Una credencial sembrada en un servidor no se pausa.
	 */
	'manual@1': {
		id: 'manual@1',
		nombre: 'Manual steps',
		clase: 'manual',
		corre: 'consola',
		destinos: TODOS,
		fuentes: ['trampa', 'registros', 'rele', 'conector'],
		requisitos: [],
		pausable: false,
		retirada: 'confirmada'
	},
	/*
	 * Microsoft Graph (D3, docs/diseno/sharepoint-onedrive.md): la consola sube el fichero
	 * cebo acuñado a una carpeta de SharePoint o de OneDrive con la aplicación de Entra del
	 * cliente, que solo tiene Sites.Selected (acceso a los sitios que él le da, uno a uno).
	 * Corre en la consola, que es la que tiene la conexión del destino tenant; la señal
	 * vuelve por la baliza del documento (relé o receptor). Retira ella misma, y solo lo
	 * que puso: borra el elemento que subió si su contenido sigue siendo el suyo.
	 */
	'graph@1': {
		id: 'graph@1',
		nombre: 'Microsoft 365 connection',
		clase: 'conector',
		corre: 'consola',
		destinos: ['tenant'],
		fuentes: ['rele', 'conector'],
		requisitos: [
			{
				hecho: 'conexion.graph.estado',
				igual: 'activa',
				siFalta: 'descarta',
				motivo: 'This tenant has no working Microsoft 365 connection.',
				remedio: 'Open the target under Targets, set up its Microsoft 365 connection and test it.'
			}
		],
		pausable: false,
		retirada: 'automatica'
	},
	/*
	 * Intune (docs/diseno/intune.md): la consola reparte a los equipos Windows gestionados
	 * del cliente los pasos PowerShell de otra vía manual@1 de la trampa, como un script de
	 * plataforma de Intune asignado a un grupo de Entra. Lo hace con una aplicación de Entra
	 * propia de esta conexión (DeviceManagementScripts.ReadWrite.All y Group.Read.All), no con
	 * la de SharePoint: quien tenga su secreto ejecuta código en los equipos del grupo. Cada
	 * equipo añade su nombre a la URL de la baliza (/d/<equipo>), así que el evento dice cuál
	 * fue. Retira ella misma: cambia el script por el de limpieza, espera y lo borra.
	 */
	'intune@1': {
		id: 'intune@1',
		nombre: 'Intune (managed Windows devices)',
		clase: 'conector',
		corre: 'consola',
		destinos: ['tenant'],
		fuentes: ['rele'],
		requisitos: [
			{
				hecho: 'conexion.intune.estado',
				igual: 'activa',
				siFalta: 'descarta',
				motivo: 'This tenant has no working Intune connection.',
				remedio: 'Open the target under Targets, set up its Intune connection and test it.'
			}
		],
		pausable: false,
		retirada: 'automatica'
	}
} satisfies Record<string, Ejecutor>);

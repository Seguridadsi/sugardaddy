// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las listas de ThreatDefence (agentic-attack-detections, MIT: LICENCIA-threatdefence.txt) con
 * que el nodo nombra a quien le ataca. Ver docs/diseno/agentes-ataque-threatdefence.md, punto 6.
 *
 * - consolas: la IP tiene a la vista el panel de un framework de ataque.
 * - informes: un informe con nombre ata la IP (o su red, en `redes`) a ataques de uno; vale
 *   hasta su fecha de revisión, porque son VPS que se reasignan.
 *
 * Arranca con la de la imagen (listas.json, de herramientas/paneles/threatdefence.ts), que
 * tienen todos los nodos, también los de Community sin registro, y se mira sin red. Entre
 * versiones llega una más nueva, firmada, por el canal o por el registro (sincronizar.ts):
 * aquí solo se cambia por una de un commit posterior, nunca por una más vieja que la que hay,
 * tampoco que la de la imagen.
 *
 * Las dos son una pista para el evento, nunca un bloqueo ni un indicador que se comparta.
 *
 * Los informes de ARTEX del paquete MMD-072-2026 de MalwareMustDie (Detection Rule License
 * 1.1, «MalwareMustDie.org - @unixfreaxjp», LICENCIA-mmd.txt) van aparte, en
 * informes-mmd.json (herramientas/paneles/mmd.py), con la misma forma. Si una IP sale en
 * las dos, manda la de ThreatDefence.
 *
 * Las IP de la infraestructura de ARTEX que publicó Cisco Talos (github.com/Cisco-Talos/IOCs,
 * CC0 1.0: LICENCIA-talos.txt) van en informes-talos.json (herramientas/paneles/talos.py):
 * comparten todas la misma fila, así que van como una fila y una lista de IP. Se miran las
 * últimas, después de ThreatDefence y MalwareMustDie, que dicen más de cada IP.
 *
 * Esas dos solo cambian con cada versión: lo que reparte la central entre versiones es solo lo
 * de ThreatDefence.
 */
import {
	masNuevaListasAgentes,
	rango,
	validarListasAgentes,
	type ConsolaAgente,
	type InformeAgente,
	type ListasAgentes
} from '@sugardaddy/canal';
import imagen from './listas.json';
import mmd from './informes-mmd.json';
import talos from './informes-talos.json';

type Rango = NonNullable<ReturnType<typeof rango>>;
type FilaInforme = InformeAgente | [string[], string, string, string | null, string, string];

const datosMmd = mmd as unknown as {
	fuente: { repo: string; commit: string; autor: string };
	informes: Record<string, FilaInforme>;
};
const datosTalos = talos as unknown as {
	fuente: { repo: string; commit: string; informe: string };
	fila: FilaInforme;
	ips: string[];
};
const ipsTalos = new Set(datosTalos.ips);

export const FUENTE_MMD = datosMmd.fuente;
export const FUENTE_TALOS = datosTalos.fuente;

export type Origen = 'imagen' | 'canal' | 'registro';
type Vigente = {
	listas: ListasAgentes;
	origen: Origen;
	consolas: Map<string, ConsolaAgente>;
	probables: Set<string>;
	informes: Map<string, InformeAgente>;
	/* Las redes de los informes: son pocas y se miran una a una. */
	redes: { r: Rango; fila: InformeAgente }[];
};

function preparar(listas: ListasAgentes, origen: Origen): Vigente {
	return {
		listas,
		origen,
		consolas: new Map(Object.entries(listas.consolas)),
		probables: new Set(listas.consolasProbables ?? []),
		informes: new Map(Object.entries(listas.informes)),
		redes: Object.entries(listas.redes).flatMap(([cidr, fila]) => {
			const r = rango(cidr);
			return r ? [{ r, fila }] : [];
		})
	};
}

/* La de la imagen pasa por la misma comprobación: si no vale, el nodo va sin lista. */
const deImagen = validarListasAgentes(imagen);
if (!deImagen.ok) console.error('[agentes-ataque] the bundled list is not valid:', deImagen.motivo);
const IMAGEN: Vigente | null = deImagen.ok ? preparar(deImagen.listas, 'imagen') : null;

let vigente: Vigente | null = IMAGEN;

/* De dónde sale y de qué commit es la que se usa ahora. */
export function fuenteListas() {
	return vigente
		? {
				...vigente.listas.fuente,
				origen: vigente.origen,
				emitida: vigente.listas.emitida ?? null,
				licencia: vigente.listas.licencia
			}
		: null;
}

/* El commit de la lista en uso, para el latido: el panel cuenta cuántos nodos tienen la suya. */
export function listasAgentesParaLatido(): { listasAgentes?: { commit: string } } {
	return vigente ? { listasAgentes: { commit: vigente.listas.fuente.commit } } : {};
}

/*
 * Toma unas listas ya comprobadas (forma y firma) si son de un commit posterior a las que hay.
 * 'vieja': de un commit anterior o del mismo; se queda la que había.
 */
export function adoptarListas(listas: ListasAgentes, origen: Origen): 'adoptada' | 'vieja' {
	if (!masNuevaListasAgentes(listas, vigente?.listas ?? null)) return 'vieja';
	vigente = preparar(listas, origen);
	return 'adoptada';
}

export type ConsolaVista = {
	agente: string;
	version: null;
	visto: string | null;
	/* 'medium' si la fuente da la detección por probable; 'high' si no. */
	confianza: 'high' | 'medium';
	/* Desde cuándo conviene volver a mirarla; null si la lista es de antes de que lo llevara. */
	revisar: string | null;
};

export function consolaEn(ip: string): ConsolaVista | null {
	const c = vigente?.consolas.get(ip);
	return c
		? {
				agente: c[0],
				version: null,
				visto: c[2],
				confianza: vigente!.probables.has(ip) ? 'medium' : 'high',
				revisar: vigente!.listas.revisarConsolas ?? null
			}
		: null;
}

export type Informe = {
	agentes: string[];
	actor: string;
	fuente: string;
	reportado: string | null;
	confianza: string;
};

/*
 * La IP sale en un informe (sola o dentro de una red) y aún no ha pasado su fecha de revisión.
 * Por orden: la IP exacta en ThreatDefence y en MalwareMustDie, las redes de ThreatDefence y Talos.
 */
export function informeDe(ip: string, ahora = new Date()): Informe | null {
	const hoy = ahora.toISOString().slice(0, 10);
	const vale = (f: FilaInforme | undefined): f is FilaInforme => !!f && f[4] >= hoy;
	const td = vigente?.informes.get(ip);
	if (vale(td)) return deFila(td);
	const m = Object.hasOwn(datosMmd.informes, ip) ? datosMmd.informes[ip] : undefined;
	if (vale(m)) return deFila(m);
	/* Después de las IP sueltas, las redes enteras de los informes de ThreatDefence. */
	const n = vigente?.redes.length && !ip.includes('/') ? rango(ip) : null;
	if (n) {
		const red = vigente!.redes.find(
			({ r, fila }) =>
				r.familia === n.familia && r.desde <= n.desde && n.desde <= r.hasta && vale(fila)
		);
		if (red) return deFila(red.fila);
	}
	const t = datosTalos.fila;
	return ipsTalos.has(ip) && vale(t) ? deFila(t) : null;
}

function deFila(f: FilaInforme): Informe {
	return { agentes: f[0], actor: f[1], fuente: f[2], reportado: f[3], confianza: f[5] };
}

/* Solo para las pruebas: vuelve a la de la imagen. */
export function _volverAImagen() {
	vigente = IMAGEN;
}

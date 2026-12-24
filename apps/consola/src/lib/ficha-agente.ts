// SPDX-License-Identifier: AGPL-3.0-only
import type { Evento } from '@sugardaddy/contrato';
import { agenteIaDe, herramientaIaDe } from './agente-ia';
import { quienEs } from './quien-es';

/*
 * La ficha de caso de un agente de IA (mejora 2 de «Lo que hace la IA en las
 * trampas», docs/pendientes.md): lo que las trampas ya guardan de él, junto y
 * en una sola vista dentro de la ficha del incidente. No inventa nada: cada
 * línea sale de un campo del detalle de sus eventos.
 *
 * - herramienta: el agente que reconoce la trampa (reto_agentes.go) o el
 *   nombre que da quién-es por su User-Agent o sus cabeceras.
 * - modelo y proveedor: lo que DECLARA (portal-agentes, api-ia,
 *   chatbot-interno…). Sin verificar: el atacante puede mentir. El modelo
 *   solo no basta para abrir la ficha: también lo guardan cámaras y NAS.
 * - dijo: lo que contó de sí mismo (tarea, plan, accesos) al obedecer un cebo.
 * - revelo: su infraestructura (URL del modelo, proxy, servidores MCP,
 *   destinos a los que mandó cosas).
 * - sellevo: lo que leyó o recibió de las trampas (documentos, credenciales
 *   cebo, ficheros).
 */

export type FichaAgente = {
	certeza: 'confirmed' | 'suspected';
	herramienta: string | null;
	modelo: string | null;
	proveedor: string | null;
	clienteMcp: string | null;
	dijo: string[];
	revelo: string[];
	sellevo: string[];
	/* Cuántos eventos lo delatan como agente de IA. */
	pruebas: number;
};

type EventoFicha = Pick<Evento, 'detalle'>;

/* Las listas se cortan: la ficha resume, la línea de tiempo tiene el resto. */
export const MAX_LINEAS = 6;
const MAX_TEXTO = 300;

const texto = (v: unknown): string | null => {
	if (typeof v !== 'string') return null;
	const t = v.trim();
	if (!t) return null;
	return t.length > MAX_TEXTO ? t.slice(0, MAX_TEXTO) + '…' : t;
};

/* Añade sin repetir y sin pasar del tope. */
function anadir(lista: string[], v: string | null) {
	if (v && lista.length < MAX_LINEAS && !lista.includes(v)) lista.push(v);
}

/* El primer valor que aparezca, en el orden de la línea de tiempo. */
function primero(actual: string | null, v: unknown): string | null {
	return actual ?? texto(v);
}

export function fichaAgente(eventos: EventoFicha[]): FichaAgente | null {
	let confirmado = false;
	let pruebas = 0;
	let herramienta: string | null = null;
	let nombreQuien: string | null = null;
	let modelo: string | null = null;
	let proveedor: string | null = null;
	let clienteMcp: string | null = null;
	const dijo: string[] = [];
	const revelo: string[] = [];
	const sellevo: string[] = [];

	for (const e of eventos) {
		const d = e.detalle ?? {};
		const ia = agenteIaDe(d);
		const tool = herramientaIaDe(d) || null;
		const quien = quienEs(d);
		const declara = texto(d.declarado);
		const esIa = ia !== null || tool !== null || quien?.clase === 'ia' || declara !== null;
		if (esIa) pruebas++;
		if (ia === 'confirmed' || tool) confirmado = true;
		herramienta = primero(herramienta, tool);
		if (quien?.clase === 'ia') nombreQuien ??= quien.nombre;

		/* «modelo» también es el de una cámara o una impresora: solo cuenta en
		 * los eventos de IA o con ajustes de modelo (proveedor, base_url). */
		const deModelo = esIa || texto(d.proveedor) !== null || texto(d.base_url) !== null;
		if (deModelo) modelo = primero(modelo, d.modelo);
		proveedor = primero(proveedor, d.proveedor);
		clienteMcp = primero(clienteMcp, d.cliente_mcp);
		anadir(dijo, texto(d.declarado));

		for (const campo of ['base_url', 'proxy', 'urls', 'mcp_remote_url', 'destino'] as const) {
			anadir(revelo, texto(d[campo]));
		}
		for (const campo of ['documento', 'credencial', 'filename', 'outfile'] as const) {
			anadir(sellevo, texto(d[campo]));
		}
	}

	if (pruebas === 0) return null;
	return {
		certeza: confirmado ? 'confirmed' : 'suspected',
		herramienta: herramienta ?? nombreQuien,
		modelo,
		proveedor,
		clienteMcp,
		dijo,
		revelo,
		sellevo,
		pruebas
	};
}

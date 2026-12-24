// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El uso de la API y del MCP en la auditoría, AGREGADO: una fila por token,
 * minuto, vía, ruta y estado, con cuántas peticiones fueron («n»). Antes cada
 * lectura dejaba una fila de un año: un SIEM que pregunta cada segundo llenaba
 * la tabla. Las escrituras siguen dejando su fila propia (escritura.ts, 'API write').
 *
 * Las cuentas se llevan en memoria y se vuelcan al pasar el minuto (o a los
 * 61 s, si no llega más tráfico): un reinicio pierde como mucho el último minuto
 * de lecturas, que no cambian nada.
 *
 * Tope GLOBAL: un volcado escribe como mucho MAX_FILAS_VOLCADO filas; las demás
 * se suman en una sola, «(other)». Y si pasa, una fila 'API token usage log
 * capped' (clase auditoria.token-api, que llega a las salidas de avisos; a lo
 * más una por hora) para que se vea que el uso crece más de lo que se detalla.
 */
import { db, schema as s } from '../db';
import type { ContextoApi } from './tokens';

export const MAX_FILAS_VOLCADO = 200;
export const MAX_CLAVES_MEMORIA = 2000;
const HORA = 3_600_000;

type Cuenta = {
	quien: string;
	token: string;
	via: string;
	recurso: string;
	estado: number;
	ip: string | null;
	minuto: number;
	n: number;
};

const cuentas = new Map<string, Cuenta>();
let temporizador: ReturnType<typeof setTimeout> | null = null;
let ultimoAviso = 0;
let volcando: Promise<void> = Promise.resolve();

const minutoDe = (ms: number) => Math.floor(ms / 60_000) * 60_000;

/* Apunta un uso. Barato: no toca la base (salvo el volcado de minutos ya cerrados, por detrás). */
export function anotarUso(
	ctx: ContextoApi,
	d: { via: 'api' | 'mcp'; recurso: string; estado: number; ip: string | null },
	ahora = Date.now()
) {
	/* Por ruta: sin la query, que cambia en cada petición. */
	const recurso = d.recurso.split('?')[0];
	const minuto = minutoDe(ahora);
	const clave = `${minuto}|${ctx.tokenId}|${d.via}|${recurso}|${d.estado}`;
	const c = cuentas.get(clave);
	if (c) {
		c.n++;
		c.ip = d.ip;
	} else if (cuentas.size < MAX_CLAVES_MEMORIA)
		cuentas.set(clave, {
			quien: ctx.quien,
			token: ctx.tokenId,
			via: d.via,
			recurso,
			estado: d.estado,
			ip: d.ip,
			minuto,
			n: 1
		});
	else {
		/* Más rutas distintas que las que caben: se suman en una por token y minuto. */
		const k = `${minuto}|${ctx.tokenId}|${d.via}|(other)|0`;
		const o = cuentas.get(k);
		if (o) o.n++;
		else
			cuentas.set(k, {
				quien: ctx.quien,
				token: ctx.tokenId,
				via: d.via,
				recurso: '(other)',
				estado: 0,
				ip: null,
				minuto,
				n: 1
			});
	}
	if (!temporizador) {
		temporizador = setTimeout(() => {
			temporizador = null;
			void volcarUso().catch((e) => console.error('[api-uso]', e));
		}, 61_000);
		temporizador.unref?.();
	}
	/* Al pasar el minuto, lo anterior se vuelca ya. */
	if ([...cuentas.values()].some((x) => x.minuto < minuto))
		void volcarUso(ahora).catch((e) => console.error('[api-uso]', e));
}

/*
 * Escribe en la auditoría las cuentas de minutos ya cerrados (o todas, con `todo`).
 * Devuelve cuántas filas escribió.
 */
export function volcarUso(ahora = Date.now(), todo = false): Promise<number> {
	/* Uno detrás de otro: quien espera el volcado ve escrito lo de los que ya iban. */
	const vuelta = volcando.then(() => volcar(ahora, todo));
	volcando = vuelta.then(
		() => undefined,
		() => undefined
	);
	return vuelta;
}

async function volcar(ahora: number, todo: boolean): Promise<number> {
	const minuto = minutoDe(ahora);
	const listas = [...cuentas.entries()].filter(([, c]) => todo || c.minuto < minuto);
	if (!listas.length) return 0;
	for (const [k] of listas) cuentas.delete(k);
	const orden = listas.map(([, c]) => c).sort((a, b) => b.n - a.n);
	const filas: { quien: string; accion: string; detalle: Record<string, unknown> }[] = orden
		.slice(0, MAX_FILAS_VOLCADO)
		.map((c) => ({
			quien: c.quien,
			accion: 'API request',
			detalle: {
				token: c.token,
				via: c.via,
				recurso: c.recurso,
				estado: c.estado,
				ip: c.ip,
				n: c.n,
				minuto: new Date(c.minuto).toISOString()
			}
		}));
	const resto = orden.slice(MAX_FILAS_VOLCADO);
	if (resto.length) {
		const peticiones = resto.reduce((t, c) => t + c.n, 0);
		filas.push({
			quien: 'API',
			accion: 'API request',
			detalle: {
				token: '(several)',
				via: 'api',
				recurso: '(other)',
				estado: 0,
				ip: null,
				n: peticiones,
				minuto: new Date(resto[0].minuto).toISOString()
			}
		});
		if (ahora - ultimoAviso >= HORA) {
			ultimoAviso = ahora;
			filas.push({
				quien: 'API',
				accion: 'API token usage log capped',
				detalle: { agrupadas: resto.length, limite: MAX_FILAS_VOLCADO, peticiones }
			});
		}
	}
	await db.insert(s.auditoria).values(filas);
	return filas.length;
}

/* Solo para las pruebas: vacía lo apuntado y el temporizador. */
export function olvidarUso() {
	cuentas.clear();
	ultimoAviso = 0;
	if (temporizador) clearTimeout(temporizador);
	temporizador = null;
}

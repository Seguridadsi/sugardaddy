// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Quién puede poner X-Forwarded-For (auditoría del 2026-11-24): solo Caddy, el
 * servicio «https» de compose.yml. La consola no tiene su IP fija (la red «nodo»
 * no lleva subred fija, para no chocar con las redes de miles de clientes), así
 * que la pregunta al DNS de Docker por su nombre y la compara con el otro extremo
 * de la conexión (platform.req.socket de adapter-node), que no se puede falsear.
 *
 * Sin esto, un contenedor de la red «nodo» que llegue a consola:3000 podía
 * escribir la cabecera y hacerse pasar por una IP de la lista de acceso, o leer la
 * credencial de las copias si la dejaba fuera.
 */
import { lookup } from 'node:dns/promises';
import { env } from '#lib/server/entorno.ts';

const VIGENCIA_MS = 60_000;
let cache: { ips: Set<string>; hasta: number } | null = null;

/* Sin el prefijo ::ffff: de IPv4 dentro de IPv6, como la ve la conexión. */
const plana = (ip: string) => ip.replace(/^::ffff:/i, '').toLowerCase();

/* La dirección del otro extremo de la conexión, o null si no hay (desarrollo, pruebas). */
export function extremo(platform: unknown): string | null {
	const req = (platform as { req?: { socket?: { remoteAddress?: string } } } | undefined)?.req;
	const ip = req?.socket?.remoteAddress;
	return ip ? plana(ip) : null;
}

async function ipsDeCaddy(forzar: boolean): Promise<Set<string>> {
	if (!forzar && cache && cache.hasta > Date.now()) return cache.ips;
	const nombres = (env.CONSOLA_PROXY || 'https')
		.split(/[\s,]+/)
		.map((n) => n.trim())
		.filter(Boolean);
	const ips = new Set<string>();
	for (const n of nombres) {
		try {
			for (const d of await lookup(n, { all: true })) ips.add(plana(d.address));
		} catch {
			/* Un nombre que no se resuelve no añade nada: cerrado. */
		}
	}
	cache = { ips, hasta: Date.now() + VIGENCIA_MS };
	return ips;
}

/*
 * ¿La conexión viene de Caddy? Si no está en lo que se sabe, se vuelve a preguntar
 * una vez sin caché: Caddy recreado cambia de IP.
 */
export async function vieneDeCaddy(ip: string): Promise<boolean> {
	const p = plana(ip);
	if ((await ipsDeCaddy(false)).has(p)) return true;
	return (await ipsDeCaddy(true)).has(p);
}

/* Para las pruebas. */
export function olvidarCaddy() {
	cache = null;
}

/*
 * Por dónde llegó cada petición (auditoría V06): hooks.server.ts lo apunta en las
 * de /api/sensor/ y ca-sensores.ts lo mira. true: por Caddy; false: directa a
 * consola:3000 (el sensor local, el actualizador o alguien que no debería); sin
 * apuntar: no se sabe (desarrollo, pruebas). Sin cambiar las 20 rutas que llaman a sensorDe.
 */
const conexiones = new WeakMap<Request, boolean>();
export const apuntarConexion = (r: Request, porCaddy: boolean) => void conexiones.set(r, porCaddy);
export const llegoPorCaddy = (r: Request): boolean | undefined => conexiones.get(r);

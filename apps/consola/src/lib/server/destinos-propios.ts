// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las IP a las que sale el propio cliente: sus salidas de avisos, sus conectores de
 * respuesta (destinosDeSalidas, que en Community no da nada), el webhook de eventos y
 * los destinos que ha escrito a mano en la salida restringida. La lista compartida
 * nunca las bloquea (inteligencia.ts, aplicarLista): meter en el EDL la IP de su SIEM,
 * de su correo o de su propio firewall le cortaría los avisos o la respuesta.
 *
 * Los destinos son host:puerto; los nombres se resuelven aquí (todas sus direcciones,
 * con un plazo corto). Lo que no resuelve se deja: es lo mejor que se puede hacer, y
 * no puede parar la lista.
 */
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { ajusteAnfitrion, destinoValido, destinoWebhook } from './anfitrion';
import { destinosDeSalidas } from './destinos-de-salidas';
import { sinMapear } from './sin-mapear';

const PLAZO_MS = 3000;
const MAX_NOMBRES = 64;

type Resolver = (host: string) => Promise<string[]>;

const resolverDns: Resolver = async (host) =>
	(await lookup(host, { all: true, verbatim: true })).map((d) => d.address);

/* host:puerto → host (sin corchetes en IPv6). Pura. */
export function hostDe(destino: string): string {
	const v6 = /^\[([^\]]+)\]:\d+$/.exec(destino);
	return v6 ? v6[1] : destino.replace(/:\d+$/, '');
}

const conPlazo = <T>(p: Promise<T>, ms: number): Promise<T | null> =>
	Promise.race([
		p.catch(() => null),
		new Promise<null>((ok) => setTimeout(() => ok(null), ms).unref?.())
	]);

/* De unos destinos host:puerto, sus IP: las que ya lo son y las de los nombres resueltos. */
export async function ipsDeDestinos(
	destinos: readonly string[],
	resolver: Resolver = resolverDns
): Promise<Set<string>> {
	const ips = new Set<string>();
	const nombres = new Set<string>();
	for (const d of destinos) {
		const h = hostDe(d).toLowerCase();
		if (isIP(h)) ips.add(sinMapear(h));
		else if (h) nombres.add(h);
	}
	const resueltos = await Promise.all(
		[...nombres].slice(0, MAX_NOMBRES).map((n) => conPlazo(resolver(n), PLAZO_MS))
	);
	for (const l of resueltos) for (const ip of l ?? []) if (isIP(ip)) ips.add(sinMapear(ip));
	return ips;
}

/* Todos los destinos propios del cliente, como host:puerto. */
export async function destinosPropios(): Promise<string[]> {
	const [tcp, udp, gancho, a] = await Promise.all([
		destinosDeSalidas(destinoValido, 'tcp'),
		destinosDeSalidas(destinoValido, 'udp'),
		destinoWebhook(),
		ajusteAnfitrion()
	]);
	return [...new Set([...tcp, ...udp, ...gancho, ...a.salida.destinos])];
}

export async function ipsDeDestinosPropios(resolver: Resolver = resolverDns) {
	return ipsDeDestinos(await destinosPropios(), resolver);
}

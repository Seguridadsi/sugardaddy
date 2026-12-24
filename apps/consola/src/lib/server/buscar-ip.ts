// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Una IP escrita en el buscador de Events. Quien pega «88.21.10.197» busca los
 * eventos que vienen de esa dirección, no un texto: se filtra por el origen,
 * que tiene índice, en vez de leer la línea de cada evento. Vale una dirección
 * entera (IPv4 o IPv6, en cualquiera de sus escrituras) o un prefijo CIDR.
 * Cualquier otra cosa (media IP, una IP con más palabras) sigue siendo texto.
 */
import { isIP } from 'node:net';

/*
 * Una IP escrita como la guarda la consola, y la misma forma que usa el panel (`ipNormalizada`,
 * apps/central/src/lib/server/ip-canonica.ts): en minúsculas, sin corchetes, IPv6 abreviada, una
 * IPv4 dentro de IPv6 (::ffff:10.0.0.5 o ::ffff:0a00:0005, como la da un servidor de doble pila)
 * como IPv4 y sin identificador de zona (`fe80::1%eth0` es la dirección fe80::1: la zona es de la
 * máquina que la ve). Nunca lanza: null si no es una IP (también si la zona no es un nombre de
 * interfaz). Sin base: solo texto, para que lo usen el buscador, la recepción de eventos y las
 * pruebas.
 */
export function normalizarIp(ip: string | null | undefined): string | null {
	if (!ip || typeof ip !== 'string' || ip.length > 80) return null;
	let t = ip
		.trim()
		.toLowerCase()
		.replace(/^\[(.*)\]$/, '$1');
	const z = t.indexOf('%');
	if (z >= 0) {
		if (!/^[\w.-]*$/.test(t.slice(z + 1))) return null;
		t = t.slice(0, z);
	}
	const v = isIP(t);
	if (!v) return null;
	if (v === 4) return t;
	let c: string;
	try {
		c = new URL(`http://[${t}]`).hostname.slice(1, -1);
	} catch {
		return null;
	}
	const m = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(c);
	if (m) {
		const a = parseInt(m[1], 16);
		const b = parseInt(m[2], 16);
		return `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`;
	}
	return c;
}

export type IpBuscada =
	| { clase: 'ip'; ip: string }
	/* `comun`: los octetos enteros que comparten todas las IPv4 del prefijo («88.21.»). */
	| { clase: 'cidr'; cidr: string; comun: string | null };

export function ipBuscada(q: string | null | undefined): IpBuscada | null {
	const t = q?.trim() ?? '';
	if (!t || /\s/.test(t)) return null;
	const barra = t.indexOf('/');
	if (barra < 0) {
		const ip = normalizarIp(t);
		return ip ? { clase: 'ip', ip } : null;
	}
	const base = t.slice(0, barra).replace(/^\[(.*)\]$/, '$1');
	const bits = t.slice(barra + 1);
	const familia = base.includes('%') ? 0 : isIP(base);
	if (!familia || !/^\d{1,3}$/.test(bits)) return null;
	const n = Number(bits);
	if (n > (familia === 4 ? 32 : 128)) return null;
	const octetos = familia === 4 ? base.split('.').slice(0, Math.floor(n / 8)) : [];
	return {
		clase: 'cidr',
		cidr: `${base.toLowerCase()}/${n}`,
		comun: octetos.length ? (n === 32 ? base : octetos.join('.') + '.') : null
	};
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Freno por clave (una IP o «todas»): cuántas veces caben en una ventana de
 * tiempo. Vive en la memoria del proceso: la consola es uno solo y lo que frena
 * es la fuerza bruta desde fuera, no la cuenta exacta tras un reinicio (un
 * reinicio no se provoca desde la red). Acotado en tamaño para que muchas IP
 * distintas no llenen la memoria: al pasar de MAX_CLAVES se olvidan las
 * ventanas ya cerradas y, si no basta, las más antiguas.
 *
 * Es una ventana fija: al empezar una nueva vuelve a haber cupo entero. Para lo
 * que frena (adivinar un código, probar contraseñas) basta, y no guarda nada
 * por petición.
 */
import { isIP } from 'node:net';

const MAX_CLAVES = 10_000;

type Ventana = { desde: number; n: number };

export class Freno {
	private ventanas = new Map<string, Ventana>();

	constructor(
		readonly max: number,
		readonly ventanaMs: number
	) {}

	/* true si cabe una más, y la cuenta; false si esa clave ya llegó al tope en esta ventana. */
	pasa(clave: string, ahora = Date.now()): boolean {
		const v = this.ventanas.get(clave);
		if (!v || ahora - v.desde >= this.ventanaMs) {
			if (!v && this.ventanas.size >= MAX_CLAVES) this.podar(ahora);
			this.ventanas.set(clave, { desde: ahora, n: 1 });
			return true;
		}
		if (v.n >= this.max) return false;
		v.n++;
		return true;
	}

	private podar(ahora: number) {
		for (const [k, v] of this.ventanas)
			if (ahora - v.desde >= this.ventanaMs) this.ventanas.delete(k);
		/*
		 * Primero se tiran las ventanas que aún no han llegado al tope, las más antiguas
		 * antes (un Map recorre en orden de alta). Las que ya lo gastaron se quedan
		 * hasta que su ventana acabe: si no, quien tiene miles de redes (un /48 de IPv6
		 * tiene 65.536 /64) agotaba su cupo, llenaba el mapa con otras redes y volvía a
		 * tenerlo entero.
		 */
		for (const [k, v] of this.ventanas) {
			if (this.ventanas.size < MAX_CLAVES * 0.9) break;
			if (v.n < this.max) this.ventanas.delete(k);
		}
		/* Si aun así no cabe (todas gastadas), lo más antiguo. */
		for (const k of this.ventanas.keys()) {
			if (this.ventanas.size < MAX_CLAVES * 0.9) break;
			this.ventanas.delete(k);
		}
	}

	/* Para las pruebas. */
	olvidar() {
		this.ventanas.clear();
	}
}

/* Los ocho grupos de una IPv6 válida (con una IPv4 al final, si la lleva, en dos grupos). */
function gruposIpv6(ip6: string): number[] | null {
	let t = ip6;
	const v4 = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(t);
	if (v4) {
		const [a, b, c, d] = v4.slice(1).map(Number);
		t = `${t.slice(0, -v4[0].length)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
	}
	const [izq, der] = t.split('::');
	const a = izq ? izq.split(':') : [];
	const b = der ? der.split(':') : [];
	const todos =
		der === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
	const n = todos.map((x) => (/^[0-9a-f]{1,4}$/.test(x) ? parseInt(x, 16) : NaN));
	return n.length === 8 && n.every((x) => x >= 0 && x <= 0xffff) ? n : null;
}

/*
 * La «red» de una dirección, que es lo que se frena: una IPv4 tal cual (también
 * la ::ffff:a.b.c.d, escrita como se escriba), y de una IPv6 su /64, que es lo
 * que tiene en casa un solo cliente. Frenar por dirección completa deja a quien
 * tiene un /64 (18 trillones de direcciones) probar una distinta en cada intento
 * y no gastar nunca el cupo.
 *
 * Lo que no es una dirección (un nombre, «unknown», un texto largo) comparte
 * una sola clave: si cada texto fuera su propia clave, quien lo controlara
 * tendría un cupo nuevo en cada intento. La IPv4 con puerto (1.2.3.4:5678,
 * como la pone el balanceador de Azure) y la IPv6 entre corchetes se reducen a
 * su dirección: con el puerto de origen cambiando en cada conexión, cada intento
 * tendría también su cupo.
 */
export function redDe(ip: string): string {
	let x = ip.trim().toLowerCase();
	const corchetes = /^\[([^\]]*)\](?::\d{1,5})?$/.exec(x);
	if (corchetes) x = corchetes[1];
	else {
		const conPuerto = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/.exec(x);
		if (conPuerto) x = conPuerto[1];
	}
	x = x.split('%')[0];
	const familia = isIP(x);
	if (familia === 4) return x;
	const g = familia === 6 ? gruposIpv6(x) : null;
	if (!g) return 'no-valida';
	if (g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff)
		return [g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff].join('.');
	return `${g
		.slice(0, 4)
		.map((n) => n.toString(16))
		.join(':')}::/64`;
}

/* La clave de una petición: su red (redDe), o «sin-ip» si no se sabe (todas las desconocidas comparten cupo). */
export const claveIp = (ip: string | null | undefined) => (ip ? `ip:${redDe(ip)}` : 'sin-ip');

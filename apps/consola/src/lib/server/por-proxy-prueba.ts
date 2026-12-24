// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Un proxy HTTP de prueba (solo para las pruebas: no lo importa la aplicación).
 * Apunta lo que le llega (la primera línea y las cabeceras) y contesta lo que
 * diga la prueba: abrir el túnel CONNECT hacia 127.0.0.1 en el puerto pedido,
 * un estado (407, 403…), cortar, no contestar nunca o, a una petición http://
 * con la URL entera, una página.
 */
import { createServer, connect, type Socket } from 'node:net';

export type PeticionProxy = { linea: string; cabeceras: Record<string, string> };
export type RespuestaProxy =
	'tunel' | 'cortar' | 'nunca' | { estado: number } | { pagina: string; tipo?: string };

export async function proxyPrueba(responder: (p: PeticionProxy) => RespuestaProxy) {
	const peticiones: PeticionProxy[] = [];
	const abiertos = new Set<Socket>();
	const s = createServer((c) => {
		abiertos.add(c);
		c.on('close', () => abiertos.delete(c));
		c.on('error', () => {});
		let crudo = Buffer.alloc(0);
		const leer = (b: Buffer) => {
			crudo = Buffer.concat([crudo, b]);
			const fin = crudo.indexOf('\r\n\r\n');
			if (fin < 0) return;
			c.off('data', leer);
			const [linea, ...resto] = crudo.subarray(0, fin).toString('latin1').split('\r\n');
			const cabeceras: Record<string, string> = {};
			for (const l of resto) {
				const i = l.indexOf(':');
				if (i > 0) cabeceras[l.slice(0, i).trim().toLowerCase()] = l.slice(i + 1).trim();
			}
			const p = { linea, cabeceras };
			peticiones.push(p);
			const r = responder(p);
			const sobra = crudo.subarray(fin + 4);
			if (r === 'nunca') return;
			if (r === 'cortar') return void c.destroy();
			if (r === 'tunel') {
				const puerto = Number(linea.match(/^CONNECT \S+:(\d+) /)?.[1]);
				const d = connect(puerto, '127.0.0.1', () => {
					c.write('HTTP/1.1 200 Connection Established\r\n\r\n');
					if (sobra.length) d.write(sobra);
					c.pipe(d).pipe(c);
				});
				abiertos.add(d);
				d.on('close', () => abiertos.delete(d));
				d.on('error', () => c.destroy());
				return;
			}
			if ('estado' in r)
				return void c.end(`HTTP/1.1 ${r.estado} Proxy\r\ncontent-length: 0\r\n\r\n`);
			const cuerpo = Buffer.from(r.pagina);
			c.end(
				Buffer.concat([
					Buffer.from(
						`HTTP/1.1 200 OK\r\ncontent-type: ${r.tipo ?? 'text/html; charset=utf-8'}\r\ncontent-length: ${cuerpo.length}\r\nconnection: close\r\n\r\n`
					),
					cuerpo
				])
			);
		};
		c.on('data', leer);
	});
	await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
	const puerto = (s.address() as { port: number }).port;
	return {
		puerto,
		peticiones,
		cerrar: () =>
			new Promise<void>((r) => {
				for (const x of abiertos) x.destroy();
				s.close(() => r());
			})
	};
}

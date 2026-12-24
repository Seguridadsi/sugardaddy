// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El canal de la vista Live: Server-Sent Events con los eventos que van entrando (cada
 * pocos segundos) y las cifras de la última hora (cada medio minuto). Necesita sesión,
 * como toda la consola (hooks.server.ts). Cada conexión dura unos minutos y se cierra:
 * el navegador vuelve a abrirla sola desde el último evento (Last-Event-ID), y así una
 * sesión que caduca o se cierra deja de recibir enseguida.
 */
import { desdeDe, resumenEnDirecto, seguidor } from '#lib/server/en-directo.ts';

const CADA_EVENTOS = 3_000;
const CADA_RESUMEN = 30_000;
const DURACION = 5 * 60_000;

export const GET = async ({ url, request }) => {
	/* El navegador manda la última marca al reconectar; la primera vez va en la URL. */
	const desde =
		desdeDe(request.headers.get('last-event-id')) ?? desdeDe(url.searchParams.get('desde'));
	const seguir = seguidor(desde ?? Date.now());
	const codificar = new TextEncoder();
	let parar = () => {};

	const cuerpo = new ReadableStream<Uint8Array>({
		start(control) {
			let vivo = true;
			let enCurso = false;
			const mandar = (texto: string) => {
				if (vivo) control.enqueue(codificar.encode(texto));
			};
			const cerrar = () => {
				if (!vivo) return;
				vivo = false;
				clearInterval(tEventos);
				clearInterval(tResumen);
				clearTimeout(tFin);
				try {
					control.close();
				} catch {
					/* Ya cerrado por el navegador. */
				}
			};
			parar = cerrar;
			const eventos = async () => {
				if (enCurso || !vivo) return;
				enCurso = true;
				try {
					const nuevos = await seguir.siguientes();
					if (nuevos.length)
						mandar(`id: ${seguir.hasta}\nevent: eventos\ndata: ${JSON.stringify(nuevos)}\n\n`);
					else mandar(': sigue\n\n');
				} catch {
					/* Un fallo de la base: se corta y el navegador reconecta. */
					cerrar();
				} finally {
					enCurso = false;
				}
			};
			const resumen = async () => {
				try {
					mandar(`event: resumen\ndata: ${JSON.stringify(await resumenEnDirecto())}\n\n`);
				} catch {
					cerrar();
				}
			};
			mandar('retry: 3000\n\n');
			const tEventos = setInterval(eventos, CADA_EVENTOS);
			const tResumen = setInterval(resumen, CADA_RESUMEN);
			const tFin = setTimeout(cerrar, DURACION);
			request.signal.addEventListener('abort', cerrar);
			void eventos();
		},
		cancel() {
			parar();
		}
	});

	return new Response(cuerpo, {
		headers: {
			'content-type': 'text/event-stream; charset=utf-8',
			'cache-control': 'no-cache, no-store',
			/* Que ningún proxy lo guarde para soltarlo de golpe. */
			'x-accel-buffering': 'no'
		}
	});
};

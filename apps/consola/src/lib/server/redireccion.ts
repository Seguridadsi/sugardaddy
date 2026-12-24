// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Páginas de redirección cebo (H46 rápida, H47 lenta). La consola escribe una página
 * HTML que el cliente sube a un servidor suyo (la intranet, un sitio interno, un
 * enlace viejo): pide la baliza del relé y manda al visitante al destino que el
 * cliente eligió, para que quien la abre no note nada.
 *
 * El relé no redirige nunca (rele/main.go, atender): una redirección abierta en el
 * dominio del relé la usaría cualquiera para phishing con el nombre de SeguridadSI, y
 * ese nombre es de todos los clientes (decidido el 2026-11-28; antes en pendientes,
 * H46/H47). Aquí quien redirige es el servidor del cliente, con su propio dominio, y
 * el relé sigue contestando su GIF.
 *
 * - Rápida: no se ve nada. Pide la baliza como imagen y salta en cuanto contesta (o a
 *   los 800 ms si tarda). Sin JavaScript, la imagen va en <noscript> y salta a 1 s.
 * - Lenta: enseña «This page has moved», con el enlace al destino, y salta a los 5 s.
 *   Se parece a un aviso de mudanza de verdad y deja más tiempo a la baliza.
 *
 * La técnica (una URL de baliza que redirige) viene de Canarytokens (GPLv3): solo la
 * idea; el código es propio.
 */

/* El destino: http(s) y sin credenciales. Lo demás (javascript:, data:) no se acepta. */
export function destinoValido(destino: unknown): URL | null {
	if (typeof destino !== 'string' || destino.length > 400) return null;
	let u: URL;
	try {
		u = new URL(destino.trim());
	} catch {
		return null;
	}
	if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
	if (u.username || u.password) return null;
	return u;
}

function attr(s: string): string {
	return s
		.replaceAll('&', '&amp;')
		.replaceAll('"', '&quot;')
		.replaceAll("'", '&#39;')
		.replaceAll('<', '&lt;')
		.replaceAll('>', '&gt;');
}

/* Una cadena de JavaScript que no puede cerrar el <script> ni romper la línea. */
function js(s: string): string {
	return JSON.stringify(s)
		.replaceAll('<', '\\u003c')
		.replaceAll('>', '\\u003e')
		.replaceAll(' ', '\\u2028')
		.replaceAll(' ', '\\u2029');
}

export function paginaRedireccion(baliza: string, destino: URL, lenta: boolean): string {
	const d = destino.href;
	const b = destinoValido(baliza);
	if (!b) throw new Error('la URL de la baliza no vale');
	const espera = lenta ? 5 : 1;
	const script = lenta
		? ''
		: `<script>(function(){var d=${js(d)},h=false,i=new Image();` +
			`function ir(){if(!h){h=true;location.replace(d);}}` +
			`i.onload=i.onerror=ir;setTimeout(ir,800);i.src=${js(b.href)};})();</script>`;
	const cuerpo = lenta
		? `<main><h1>This page has moved</h1><p>You will be taken to the new address in a few seconds.</p>` +
			`<p><a href="${attr(d)}">${attr(d)}</a></p></main>` +
			`<img src="${attr(b.href)}" width="1" height="1" alt="" style="position:absolute">`
		: `<noscript><img src="${attr(b.href)}" width="1" height="1" alt=""></noscript>`;
	const estilo = lenta
		? '<style>body{font:16px/1.5 system-ui,sans-serif;margin:15vh auto;max-width:36rem;padding:0 1rem;color:#222}a{word-break:break-all}</style>'
		: '';
	return (
		'<!doctype html>\n<html lang="en"><head><meta charset="utf-8">' +
		'<meta name="viewport" content="width=device-width,initial-scale=1">' +
		`<meta http-equiv="refresh" content="${espera};url=${attr(d)}">` +
		`<title>${lenta ? 'Page moved' : 'Redirecting'}</title>${estilo}${script}</head>` +
		`<body>${cuerpo}</body></html>\n`
	);
}

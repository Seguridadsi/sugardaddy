// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Un dibujo SVG de la página a PNG, en el navegador: se copia con los colores ya
 * calculados (las variables CSS no viajan fuera de la página), se pinta en un canvas
 * con el fondo del tema y se descarga. Sin servidor y sin librerías.
 */
const PROPIEDADES = [
	'fill',
	'stroke',
	'stroke-width',
	'stroke-opacity',
	'fill-opacity',
	'opacity',
	'stroke-linecap'
] as const;

export function svgConEstilos(origen: SVGSVGElement): string {
	const copia = origen.cloneNode(true) as SVGSVGElement;
	const de = origen.querySelectorAll<SVGElement>('*');
	const a = copia.querySelectorAll<SVGElement>('*');
	de.forEach((el, i) => {
		const calculado = getComputedStyle(el);
		const destino = a[i];
		for (const p of PROPIEDADES) destino.style.setProperty(p, calculado.getPropertyValue(p));
		/* Los pulsos van animados: en una foto no pintan nada. */
		if (calculado.animationName !== 'none') destino.style.setProperty('display', 'none');
	});
	copia.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
	return new XMLSerializer().serializeToString(copia);
}

export async function descargarPng(
	origen: SVGSVGElement,
	nombre: string,
	anchoSalida = 2000
): Promise<void> {
	const caja = origen.viewBox.baseVal;
	const escala = anchoSalida / (caja.width || origen.clientWidth || 1);
	const alto = Math.round((caja.height || origen.clientHeight) * escala);
	/* data: y no blob:, que la política de seguridad de la página no deja cargar como imagen. */
	const url = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svgConEstilos(origen));
	const img = new Image();
	img.width = anchoSalida;
	img.height = alto;
	await new Promise<void>((bien, mal) => {
		img.onload = () => bien();
		img.onerror = () => mal(new Error('No se pudo dibujar el mapa'));
		img.src = url;
	});
	const lienzo = document.createElement('canvas');
	lienzo.width = anchoSalida;
	lienzo.height = alto;
	const ctx = lienzo.getContext('2d');
	if (!ctx) throw new Error('Sin canvas');
	ctx.fillStyle = getComputedStyle(document.body).getPropertyValue('--surface') || '#fff';
	ctx.fillRect(0, 0, anchoSalida, alto);
	ctx.drawImage(img, 0, 0, anchoSalida, alto);
	const png = await new Promise<Blob | null>((r) => lienzo.toBlob(r, 'image/png'));
	if (!png) throw new Error('Sin PNG');
	const enlace = document.createElement('a');
	enlace.href = URL.createObjectURL(png);
	enlace.download = nombre;
	enlace.click();
	setTimeout(() => URL.revokeObjectURL(enlace.href), 10_000);
}

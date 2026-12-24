// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La raíz de firma (docs/diseno/firmas-raiz.md §2, revisión del 2026-11-14, R4-A; K14).
 *
 * El modelo es el de TUF: unas pocas claves raíz, fuera de línea (dos llaves físicas), firman
 * un documento con caducidad que dice cuáles son las claves de trabajo (las de los cuatro usos
 * y las de las marcas de tiempo). Las de trabajo viven en el Key Vault y se pueden rotar con
 * un documento nuevo; la raíz solo se saca del cajón para eso, una vez al año o si algo cae.
 *
 *   { tipo: 'raiz', version, emitida, caduca,
 *     raiz:   { claves: [pública, …], umbral },   quién firma la raíz siguiente
 *     claves: "<formato de PUBLICACION_CLAVES>",  las de trabajo de los cuatro usos
 *     marcas: "<formato de PUBLICACION_MARCAS>",  las de la marca de tiempo
 *     legado?: "<pública>" }                     la de legado, si aún vale
 *
 * Vale si la firman al menos `umbral` claves distintas de la raíz en la que ya se confía. Una
 * raíz de versión mayor (rotación) tiene que venir firmada además por `umbral` de las suyas:
 * así nadie la cambia con las viejas solas ni con las nuevas solas. Nunca se acepta una
 * versión menor que la conocida (vuelta atrás) ni una caducada (las claves de trabajo caducan
 * con ella). El gemelo en Go está en sensor/internal/actualizador/raiz.go.
 *
 * Un nodo o un panel con ancla (PUBLICACION_RAIZ) no se fía de sus listas para una versión:
 * la versión trae su raíz firmada (`raiz`) y las claves que la pueden firmar salen de ella
 * (confianzaConRaiz). La caducidad solo se mira al aceptar una versión nueva (raizVigente): lo
 * ya instalado no deja de ser auténtico porque su raíz caduque después. Sin ancla, todo va como
 * antes (la transición, y los Community ya instalados).
 */
import {
	esClaveVerificable,
	firmaValida,
	huellaDe,
	leerConfianza,
	motivoClaves,
	motivoClavesMarca,
	type Confianza,
	type Firma,
	type Firmante,
	type RaizDeConfianza
} from './confianza.ts';

export type Raiz = {
	tipo: 'raiz';
	version: number;
	emitida: string;
	caduca: string;
	raiz: { claves: string[]; umbral: number };
	claves: string;
	marcas: string;
	legado?: string;
};

export type RaizFirmada = { raiz: string; firmas: Firma[] };

const MAX_RAICES = 8;

/* El texto de PUBLICACION_RAIZ de una raíz de confianza. */
export const anclaDe = (c: Pick<RaizDeConfianza, 'claves' | 'umbral'>) =>
	`${c.umbral}:${c.claves.join(',')}`;

function motivoForma(r: Raiz): string | null {
	if (!r || typeof r !== 'object' || r.tipo !== 'raiz') return 'it is not a root document';
	if (!Number.isSafeInteger(r.version) || r.version < 1) return 'malformed root version';
	if (!Number.isFinite(Date.parse(r.emitida)) || !Number.isFinite(Date.parse(r.caduca)))
		return 'malformed root dates';
	const k = r.raiz?.claves;
	if (
		!Array.isArray(k) ||
		k.length === 0 ||
		k.length > MAX_RAICES ||
		!k.every(esClaveVerificable) ||
		new Set(k).size !== k.length
	)
		return 'malformed root keys';
	if (!Number.isSafeInteger(r.raiz.umbral) || r.raiz.umbral < 1 || r.raiz.umbral > k.length)
		return 'malformed root threshold';
	if (typeof r.claves !== 'string' || typeof r.marcas !== 'string') return 'malformed working keys';
	if (r.legado !== undefined && r.legado !== '' && !esClaveVerificable(r.legado))
		return 'malformed legacy key';
	return motivoClaves(r.claves) ?? motivoClavesMarca(r.marcas);
}

/* Cuántas claves distintas de `claves` firmaron el texto. */
export function cuantasFirman(claves: readonly string[], texto: string, firmas: unknown) {
	if (!Array.isArray(firmas)) return 0;
	const vistas = new Set<string>();
	for (const f of firmas.slice(0, 16) as Partial<Firma>[]) {
		if (!f || typeof f.clave !== 'string' || typeof f.firma !== 'string') continue;
		const p = claves.find((c) => huellaDe(c) === f.clave);
		if (p && !vistas.has(f.clave) && firmaValida(p, texto, f.firma)) vistas.add(f.clave);
	}
	return vistas.size;
}

type RaizVerificada =
	{ ok: true; raiz: Raiz; confianza: RaizDeConfianza } | { ok: false; motivo: string };

export function verificarRaiz(
	conf: RaizDeConfianza,
	f: RaizFirmada,
	ahora = Date.now()
): RaizVerificada {
	const v = verificarRaizFirmas(conf, f);
	if (!v.ok) return v;
	const m = motivoCaducada(v.raiz, ahora);
	return m ? { ok: false, motivo: m } : v;
}

const motivoCaducada = (r: Raiz, ahora: number) =>
	Date.parse(r.caduca) <= ahora
		? `the signing root has expired (${r.caduca}): SeguridadSI has to renew it`
		: null;

/* Todo menos la caducidad (como verificarRaizFirmas en Go). */
export function verificarRaizFirmas(conf: RaizDeConfianza, f: RaizFirmada): RaizVerificada {
	if (
		!f ||
		typeof f.raiz !== 'string' ||
		!Array.isArray(f.firmas) ||
		f.firmas.length === 0 ||
		f.firmas.length > 16
	)
		return { ok: false, motivo: 'does not have the form of a signed root' };
	let r: Raiz;
	try {
		r = JSON.parse(f.raiz) as Raiz;
	} catch {
		return { ok: false, motivo: 'it is not a root document' };
	}
	const m = motivoForma(r);
	if (m) return { ok: false, motivo: m };
	if (r.version < conf.version)
		return { ok: false, motivo: `root version ${r.version} is older than ${conf.version}` };
	if (cuantasFirman(conf.claves, f.raiz, f.firmas) < conf.umbral)
		return { ok: false, motivo: 'not enough signatures from the trusted root' };
	if (r.version > conf.version && cuantasFirman(r.raiz.claves, f.raiz, f.firmas) < r.raiz.umbral)
		return { ok: false, motivo: 'the new root is not signed by its own keys' };
	return {
		ok: true,
		raiz: r,
		confianza: { claves: r.raiz.claves, umbral: r.raiz.umbral, version: r.version }
	};
}

/* Firma una raíz con cada una de las llaves que se presenten (cada una, en `firmas`). */
export function firmarRaiz(r: Raiz, firmantes: readonly Firmante[]): RaizFirmada {
	const m = motivoForma(r);
	if (m) throw new Error(m);
	const texto = JSON.stringify(r);
	return {
		raiz: texto,
		firmas: firmantes.map((k) => {
			const firma = k.firmar(texto);
			if (!firmaValida(k.publica, texto, firma))
				throw new Error(`la firma de la llave ${huellaDe(k.publica)} no se comprueba`);
			return { clave: huellaDe(k.publica), firma };
		})
	};
}

/* La raíz firmada que lleva el texto de una versión, o null. */
function raizDeLaVersion(texto: string): RaizFirmada | null {
	try {
		const r = (JSON.parse(texto) as { raiz?: RaizFirmada } | null)?.raiz;
		return r && typeof r === 'object' ? r : null;
	} catch {
		return null;
	}
}

/*
 * La confianza con la que comprobar esta versión. Sin ancla, la misma. Con ancla, la raíz que
 * trae la versión tiene que valer contra ella (firmas, versión no menor que la vista) y las
 * claves de trabajo y la de legado salen de esa raíz.
 */
export function confianzaConRaiz(
	c: Confianza,
	releaseTexto: string
): { ok: true; confianza: Confianza; raiz: Raiz | null } | { ok: false; motivo: string } {
	if (c.raizMal) return { ok: false, motivo: c.raizMal };
	if (!c.raiz) return { ok: true, confianza: c, raiz: null };
	const rf = raizDeLaVersion(releaseTexto);
	if (!rf)
		return { ok: false, motivo: 'the version does not carry the signing root this node requires' };
	const v = verificarRaizFirmas(c.raiz, rf);
	if (!v.ok) return { ok: false, motivo: `signing root: ${v.motivo}` };
	return {
		ok: true,
		confianza: { ...leerConfianza(v.raiz.claves, v.raiz.legado), raiz: c.raiz },
		raiz: v.raiz
	};
}

/* Al aceptar una versión nueva: con ancla, la raíz que trae no puede estar caducada. */
export function raizVigente(c: Confianza, releaseTexto: string, ahora = Date.now()): string | null {
	if (!c.raiz && !c.raizMal) return null;
	const v = confianzaConRaiz(c, releaseTexto);
	if (!v.ok) return v.motivo;
	return v.raiz ? motivoCaducada(v.raiz, ahora) : null;
}

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * El SBOM firmado de una imagen, leído del registro (docs/administrador/publicar/atestaciones.md).
 * Cada imagen de Cloud lleva junto a ella, en la etiqueta sha256-<huella>.att, sus atestaciones
 * en sobres DSSE firmados con la clave de Cloud; una de ellas es su SBOM en CycloneDX. Aquí solo
 * se lee y se comprueba: lo que escribe y firma es herramientas/atestaciones.ts, y
 * sbom-verificar.spec.ts abre con esto lo que aquello firma.
 *
 * Sin estado ni entorno: quién pide al registro y con qué claves se comprueba lo dice quien llama.
 */
import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';

const TIPO_INTOTO = 'application/vnd.in-toto+json';
const STATEMENT = 'https://in-toto.io/Statement/v1';
const CYCLONEDX = 'https://cyclonedx.org/bom';
const MT_DSSE = 'application/vnd.dsse.envelope.v1+json';
const MT_MANIFIESTO = 'application/vnd.oci.image.manifest.v1+json';
const MAX_MANIFIESTO = 1 << 20;
/* Un SBOM de una imagen con Node y sus dependencias pesa unos megas. */
export const MAX_SBOM = 64 << 20;
const MAX_CAPAS = 16;

export type Ref = { registro: string; repo: string; digest: string };

/* registro/repo[:etiqueta]@sha256:… o null. */
export function leerRef(s: string): Ref | null {
	const m =
		/^([A-Za-z0-9.-]+(?::\d{1,5})?)\/([a-z0-9._/-]{1,200}?)(?::[A-Za-z0-9._-]{1,128})?@(sha256:[0-9a-f]{64})$/.exec(
			s
		);
	return m ? { registro: m[1], repo: m[2], digest: m[3] } : null;
}

const sha256 = (b: Uint8Array) => 'sha256:' + createHash('sha256').update(b).digest('hex');

/* Una clave pública en base64 (SPKI DER), como las de PUBLICACION_CLAVES. */
export function clavePublica(b64: string): KeyObject | null {
	try {
		return createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' });
	} catch {
		return null;
	}
}

/* Como firma cosign: Ed25519 tal cual, ECDSA P-256 en DER. */
function firmaValida(k: KeyObject, datos: Buffer, firma: Buffer): boolean {
	try {
		if (k.asymmetricKeyType === 'ed25519') return verify(null, datos, k, firma);
		if (k.asymmetricKeyType === 'ec')
			return verify('sha256', datos, { key: k, dsaEncoding: 'der' }, firma);
	} catch {
		/* una firma mal formada no vale */
	}
	return false;
}

/* El statement de un sobre DSSE, si alguna de sus firmas es de una de esas claves. */
export function abrirSobre(s: unknown, claves: KeyObject[]): Record<string, unknown> | null {
	const x = s as { payloadType?: unknown; payload?: unknown; signatures?: unknown };
	if (x?.payloadType !== TIPO_INTOTO || typeof x.payload !== 'string') return null;
	const cuerpo = Buffer.from(x.payload, 'base64').toString();
	const texto = Buffer.from(
		`DSSEv1 ${Buffer.byteLength(TIPO_INTOTO)} ${TIPO_INTOTO} ${Buffer.byteLength(cuerpo)} ${cuerpo}`
	);
	const firmas = Array.isArray(x.signatures) ? x.signatures.slice(0, 8) : [];
	const ok = firmas.some(
		(f) =>
			typeof f?.sig === 'string' &&
			claves.some((k) => firmaValida(k, texto, Buffer.from(f.sig, 'base64')))
	);
	if (!ok) return null;
	try {
		return JSON.parse(cuerpo);
	} catch {
		return null;
	}
}

/* Lo que se le pide al registro: el manifiesto de una etiqueta (null si no existe) y un blob. */
export type Lector = {
	manifiesto: (repo: string, etiqueta: string) => Promise<Uint8Array | null>;
	blob: (repo: string, digest: string) => Promise<Uint8Array>;
};

export class SinSbom extends Error {}

/*
 * El SBOM (CycloneDX) de esa imagen: el de un sobre firmado por una de las claves y que
 * dice ser de esa huella. Lanza SinSbom si la imagen no lo lleva o no es de fiar.
 */
export async function sbomFirmado(
	ref: Ref,
	claves: KeyObject[],
	reg: Lector
): Promise<Record<string, unknown>> {
	if (!claves.length) throw new SinSbom('no trusted key to check it against');
	const m = await reg.manifiesto(ref.repo, `${ref.digest.replace(':', '-')}.att`);
	if (!m) throw new SinSbom('this image has no signed attestations in the registry');
	let capas: { digest?: unknown; mediaType?: unknown; size?: unknown }[] = [];
	try {
		const j = JSON.parse(Buffer.from(m).toString());
		if (Array.isArray(j?.layers)) capas = j.layers.slice(0, MAX_CAPAS);
	} catch {
		throw new SinSbom('the attestation manifest is not valid');
	}
	for (const c of capas) {
		if (c.mediaType !== MT_DSSE || typeof c.digest !== 'string') continue;
		if (!/^sha256:[0-9a-f]{64}$/.test(c.digest)) continue;
		if (typeof c.size === 'number' && c.size > MAX_SBOM) continue;
		const b = await reg.blob(ref.repo, c.digest);
		if (sha256(b) !== c.digest) continue;
		let sobre: unknown;
		try {
			sobre = JSON.parse(Buffer.from(b).toString());
		} catch {
			continue;
		}
		const s = abrirSobre(sobre, claves);
		if (!s || s._type !== STATEMENT || s.predicateType !== CYCLONEDX) continue;
		const sujetos = Array.isArray(s.subject) ? s.subject : [];
		if (
			!sujetos.some(
				(x) =>
					x?.name === `${ref.registro}/${ref.repo}` && `sha256:${x?.digest?.sha256}` === ref.digest
			)
		)
			continue;
		const bom = s.predicate as Record<string, unknown> | undefined;
		if (bom?.bomFormat !== 'CycloneDX') continue;
		return bom;
	}
	throw new SinSbom('this image has no SBOM signed by a trusted key');
}

/* ---------- El registro, solo lectura ---------- */

async function cuerpoAcotado(r: Response, max: number): Promise<Uint8Array> {
	const largo = Number(r.headers.get('content-length') ?? 0);
	if (largo > max) throw new Error('the registry answer is too large');
	const partes: Uint8Array[] = [];
	let total = 0;
	const lector = r.body?.getReader();
	if (!lector) return new Uint8Array();
	for (;;) {
		const { done, value } = await lector.read();
		if (done) break;
		total += value.length;
		if (total > max) {
			await lector.cancel();
			throw new Error('the registry answer is too large');
		}
		partes.push(value);
	}
	return Buffer.concat(partes);
}

/*
 * Un lector de un registro OCI por https, con usuario y token (Basic, o el Bearer que da el
 * propio registro). La credencial solo se manda a ese host: un reto que apunte a otro se
 * rechaza, y no se siguen redirecciones con ella.
 */
export function lectorDeRegistro(
	host: string,
	auth: { usuario: string; clave: string },
	pedir: typeof fetch = fetch,
	esperaMs = 30_000
): Lector {
	if (!/^[A-Za-z0-9.-]+(:\d{1,5})?$/.test(host)) throw new Error('registry host not valid');
	const base = `https://${host}/v2/`;
	const basica = 'Basic ' + Buffer.from(`${auth.usuario}:${auth.clave}`).toString('base64');
	const tokens = new Map<string, string>();
	const token = async (reto: string, repo: string): Promise<string | null> => {
		if (/^Basic/i.test(reto)) return basica;
		const p = Object.fromEntries([...reto.matchAll(/(\w+)="([^"]*)"/g)].map((x) => [x[1], x[2]]));
		let u: URL;
		try {
			u = new URL(p.realm ?? '');
		} catch {
			return null;
		}
		if (u.protocol !== 'https:' || u.host !== host) return null;
		if (p.service) u.searchParams.set('service', p.service);
		u.searchParams.set('scope', `repository:${repo}:pull`);
		const r = await pedir(u, {
			headers: { authorization: basica },
			redirect: 'error',
			signal: AbortSignal.timeout(esperaMs)
		});
		if (!r.ok) throw new Error(`the registry does not grant access (${r.status})`);
		const j = JSON.parse(Buffer.from(await cuerpoAcotado(r, 1 << 16)).toString());
		const t = j?.access_token ?? j?.token;
		return typeof t === 'string' ? `Bearer ${t}` : null;
	};
	const leer = async (repo: string, ruta: string, acepta?: string) => {
		const con = (a?: string) =>
			pedir(base + ruta, {
				headers: { ...(acepta ? { accept: acepta } : {}), ...(a ? { authorization: a } : {}) },
				/* Un blob puede redirigir al almacenamiento: se sigue, pero sin la credencial. */
				redirect: 'manual',
				signal: AbortSignal.timeout(esperaMs)
			});
		let r = await con(tokens.get(repo));
		if (r.status === 401) {
			const a = await token(r.headers.get('www-authenticate') ?? '', repo);
			if (!a) throw new Error('the registry asks for a credential this node cannot give');
			tokens.set(repo, a);
			r = await con(a);
		}
		if (r.status >= 300 && r.status < 400) {
			const destino = new URL(r.headers.get('location') ?? '', base);
			if (destino.protocol !== 'https:') throw new Error('the registry redirects out of https');
			r = await pedir(destino, { redirect: 'error', signal: AbortSignal.timeout(esperaMs) });
		}
		return r;
	};
	return {
		async manifiesto(repo, etiqueta) {
			const r = await leer(repo, `${repo}/manifests/${etiqueta}`, MT_MANIFIESTO);
			if (r.status === 404) return null;
			if (!r.ok) throw new Error(`the registry cannot be read (${r.status})`);
			return cuerpoAcotado(r, MAX_MANIFIESTO);
		},
		async blob(repo, digest) {
			const r = await leer(repo, `${repo}/blobs/${digest}`);
			if (!r.ok) throw new Error(`the registry cannot be read (${r.status})`);
			return cuerpoAcotado(r, MAX_SBOM);
		}
	};
}

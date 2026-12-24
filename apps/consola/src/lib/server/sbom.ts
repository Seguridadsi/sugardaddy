// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los SBOM de lo que este nodo tiene instalado, para que el cliente los baje desde su
 * consola (docs/administrador/publicar/atestaciones.md). Las imágenes salen de la versión
 * firmada (consola, sensor y actualizador) y de las trampas de contenedor en marcha; el
 * SBOM de cada una se lee de su registro con la credencial de solo lectura del nodo y se
 * comprueba con las claves de Cloud antes de darlo (sbom-verificar.ts).
 *
 * Solo las imágenes del registro del nodo: Community (sin credencial) publica los suyos en
 * GitHub, y las trampas de partner son de otro registro y otra firma.
 */
import { and, eq } from 'drizzle-orm';
import { env } from '#lib/server/entorno.ts';
import { db, schema as s } from './db';
import { releaseDelNodo } from './canal';
import { honeycosas, viaContenedor } from './catalogo';
import { confianza } from './claves';
import { clavePublica, lectorDeRegistro, leerRef, sbomFirmado, type Ref } from './sbom-verificar';
import type { KeyObject } from 'node:crypto';

export type ImagenInstalada = { id: string; nombre: string; ref: Ref; version: string | null };

const registro = () => (env.REGISTRO ?? '').trim().toLowerCase();

/* Hay de dónde leerlos y con qué comprobarlos. */
export function sbomDisponible(): boolean {
	return !!(registro() && env.REGISTRO_USUARIO && env.REGISTRO_TOKEN && clavesDeCloud().length);
}

function clavesDeCloud(): KeyObject[] {
	const c = confianza();
	if (!c) return [];
	return [...c.claves.filter((k) => k.uso === 'cloud').map((k) => k.publica), c.legado]
		.map((b64) => (b64 ? clavePublica(b64) : null))
		.filter((k): k is KeyObject => !!k);
}

/* Lo instalado que viene del registro del nodo, por orden: el nodo y luego sus trampas. */
export async function imagenesInstaladas(): Promise<ImagenInstalada[]> {
	const reg = registro();
	if (!reg) return [];
	const fuera: ImagenInstalada[] = [];
	const anadir = (
		id: string,
		nombre: string,
		imagen: string | undefined,
		version: string | null
	) => {
		const ref = imagen ? leerRef(imagen) : null;
		if (ref && ref.registro.toLowerCase() === reg && !fuera.some((x) => x.id === id))
			fuera.push({ id, nombre, ref, version });
	};
	try {
		const { release } = await releaseDelNodo();
		anadir('console', 'Console', release.servicios?.consola, release.version);
		anadir('sensor', 'Sensor', release.servicios?.sensor, release.version);
		anadir('updater', 'Updater', release.actualizador, release.version);
	} catch {
		/* sin versión firmada a mano (canal cortado): quedan las trampas */
	}
	const filas = await db
		.selectDistinct({ modulo: s.trampas.modulo })
		.from(s.trampas)
		.where(and(eq(s.trampas.tipo, 'contenedor'), eq(s.trampas.activo, true)));
	const enMarcha = new Set(filas.map((f) => f.modulo));
	for (const h of honeycosas()) {
		if (!enMarcha.has(h.id)) continue;
		const carga = viaContenedor(h)?.carga as { contenedor?: { imagen?: string } } | undefined;
		anadir(`trap-${h.id}`, h.nombre, carga?.contenedor?.imagen, h.versionModulo ?? null);
	}
	return fuera;
}

/* Los ya comprobados, por huella: una atestación no cambia. Pocos, que pesan. */
const cache = new Map<string, string>();
const MAX_CACHE = 4;

/* El SBOM de una de las imágenes instaladas, en JSON, o null si ese id no es de aquí. */
export async function sbomDe(
	id: string
): Promise<{ imagen: ImagenInstalada; json: string } | null> {
	if (!sbomDisponible()) return null;
	const imagen = (await imagenesInstaladas()).find((x) => x.id === id);
	if (!imagen) return null;
	const guardado = cache.get(imagen.ref.digest);
	if (guardado) return { imagen, json: guardado };
	const bom = await sbomFirmado(
		imagen.ref,
		clavesDeCloud(),
		lectorDeRegistro(registro(), {
			usuario: env.REGISTRO_USUARIO ?? '',
			clave: env.REGISTRO_TOKEN ?? ''
		})
	);
	const json = JSON.stringify(bom, null, 1) + '\n';
	if (cache.size >= MAX_CACHE) cache.delete(cache.keys().next().value as string);
	cache.set(imagen.ref.digest, json);
	return { imagen, json };
}

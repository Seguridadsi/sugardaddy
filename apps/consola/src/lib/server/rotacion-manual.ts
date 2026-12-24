// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La rotación de lo sembrado con pasos a mano (D7, docs/diseno/inventario-colocaciones.md):
 * la consola no llega a las máquinas del cliente, así que rotar es acuñar una baliza nueva
 * (token nuevo), darle al cliente los pasos para sustituir la copia que puso —o un script que
 * la sustituye solo donde se puso y solo si sigue siendo la nuestra— y esperar a que diga
 * que ya está o a que llegue la primera señal del token nuevo.
 *
 * Mientras tanto la baliza vigente (la anterior) sigue avisando: una rotación sin hacer nunca
 * deja la trampa ciega. Al confirmar, la nueva pasa a vigente y la anterior sigue avisando
 * hasta el final de su gracia (o se retira en ese momento, si la gracia ya pasó); entonces se
 * borra y su token deja de existir, como el de una trampa retirada.
 *
 * Empezarla (acuñar y generar los pasos) vive en alta.ts (iniciarRotacion), con el resto de
 * lo que genera pasos. Aquí, el estado: qué hay en curso, confirmar, cancelar, retirar los
 * tokens anteriores y el script de sustituir. Sin importar balizas.ts ni alta.ts: balizas.ts
 * confirma desde aquí al recibir la primera señal del token nuevo.
 *
 * Es de la edición Community, como el resto de lo que se siembra a mano.
 */
import { and, desc, eq, inArray, isNotNull, isNull, lte } from 'drizzle-orm';
import { db, schema as s } from './db';
import type { Bd, Tx } from './destinos';
import { marcarSustituida } from './colocaciones';

/* Cuánto sigue avisando el token anterior desde que empieza la rotación. */
export const GRACIA_DIAS = 14;
/* Quién firma en la auditoría lo que hace la consola sola al rotar. */
export const QUIEN_ROTACION = 'sugardaddy (rotation)';

type FilaColocacion = typeof s.colocaciones.$inferSelect;
type FilaBaliza = typeof s.balizas.$inferSelect;

/*
 * La rotación a medias de una trampa: su colocación nueva (pendiente y con «sustituye»: la
 * de un conector nace ya colocada) y la baliza nueva. null si no hay ninguna.
 */
export async function rotacionEnCurso(
	bd: Bd,
	trampa: string
): Promise<{ colocacion: FilaColocacion; baliza: FilaBaliza | null } | null> {
	const [c] = await bd
		.select()
		.from(s.colocaciones)
		.where(
			and(
				eq(s.colocaciones.trampa, trampa),
				eq(s.colocaciones.estado, 'pendiente'),
				isNotNull(s.colocaciones.sustituye)
			)
		)
		.orderBy(desc(s.colocaciones.creado))
		.limit(1);
	if (!c) return null;
	const [b] = await bd
		.select()
		.from(s.balizas)
		.where(and(eq(s.balizas.trampa, trampa), eq(s.balizas.rotacion, 'nueva')));
	return { colocacion: c, baliza: b ?? null };
}

/*
 * Confirmar la rotación (dentro de la transacción de quien llama): la baliza nueva pasa a
 * vigente; la vigente, a anterior hasta el final de su gracia (o se borra ya, si pasó); los
 * pasos de la trampa pasan a ser los de la colocación nueva (sus pasos de retirar son los de
 * lo que ahora está puesto); la colocación vieja queda sustituida y la nueva, colocada.
 * «usuario» (Ya la he sustituido) deja la trampa colocada sin comprobar, como «Ya está
 * hecho»: lo nuevo aún no ha dado señal. «senal» es esa señal. false si no había rotación.
 */
export async function confirmarRotacion(
	tx: Tx,
	trampa: string,
	por: 'usuario' | 'senal',
	quien: string,
	ahora = new Date()
): Promise<boolean> {
	const r = await rotacionEnCurso(tx, trampa);
	if (!r || !r.baliza) return false;
	const gracia = r.colocacion.graciaHasta;
	const retirarEl = gracia && gracia.getTime() > ahora.getTime() ? gracia : null;
	/* La anterior de una rotación de antes que aún esté en su gracia: se retira ya (solo una). */
	await tx
		.delete(s.balizas)
		.where(and(eq(s.balizas.trampa, trampa), eq(s.balizas.rotacion, 'anterior')));
	const vigente = and(eq(s.balizas.trampa, trampa), isNull(s.balizas.rotacion));
	if (retirarEl) await tx.update(s.balizas).set({ rotacion: 'anterior', retirarEl }).where(vigente);
	else await tx.delete(s.balizas).where(vigente);
	await tx
		.update(s.balizas)
		.set({ rotacion: null, retirarEl: null })
		.where(eq(s.balizas.token, r.baliza.token));
	const [t] = await tx
		.select({ colocacion: s.trampas.colocacion })
		.from(s.trampas)
		.where(eq(s.trampas.id, trampa));
	await tx
		.update(s.trampas)
		.set({
			...(r.colocacion.pasos ? { manual: r.colocacion.pasos } : {}),
			/* Quien recibe la señal es el de la baliza nueva (el receptor pudo cambiar). */
			sensor: r.baliza.sensor,
			...(por === 'usuario' && t?.colocacion !== 'retirando'
				? {
						colocacion: 'colocada' as const,
						colocacionMotivo: null,
						colocacionCuando: ahora,
						comprobada: null
					}
				: {})
		})
		.where(eq(s.trampas.id, trampa));
	if (r.colocacion.sustituye) await marcarSustituida(tx, r.colocacion.sustituye, ahora);
	await tx
		.update(s.colocaciones)
		.set({
			estado: 'colocada',
			motivo: null,
			sembrada: ahora,
			vista: ahora,
			confirmadaPor: por,
			graciaHasta: retirarEl ?? ahora
		})
		.where(eq(s.colocaciones.id, r.colocacion.id));
	await tx.insert(s.auditoria).values({
		quien,
		accion: 'decoy rotation confirmed',
		detalle: {
			id: trampa,
			colocacion: r.colocacion.id,
			anterior: r.colocacion.sustituye,
			por,
			anteriorHasta: (retirarEl ?? ahora).toISOString(),
			...(r.colocacion.pasos ? { pasos: r.colocacion.pasos.sha256 } : {})
		}
	});
	return true;
}

/* «Ya la he sustituido», en su propia transacción y con la trampa bloqueada. */
export async function confirmarRotacionManual(
	quien: string,
	trampa: string
): Promise<'confirmada' | 'no-existe' | 'sin-rotacion'> {
	return db.transaction(async (tx: Tx) => {
		const [t] = await tx
			.select({ id: s.trampas.id })
			.from(s.trampas)
			.where(eq(s.trampas.id, trampa))
			.for('update');
		if (!t) return 'no-existe';
		return (await confirmarRotacion(tx, trampa, 'usuario', quien)) ? 'confirmada' : 'sin-rotacion';
	});
}

/*
 * La baliza de un aviso que acaba de entrar es la nueva de una rotación: su primera señal
 * confirma que lo nuevo está puesto (balizas.ts, atribuirBaliza y el «sigo vivo»).
 */
export async function alRecibirSenal(
	tx: Tx,
	b: Pick<FilaBaliza, 'trampa' | 'rotacion'>,
	ahora = new Date()
): Promise<void> {
	if (b.rotacion !== 'nueva') return;
	await confirmarRotacion(tx, b.trampa, 'senal', QUIEN_ROTACION, ahora);
}

/*
 * Cancelar la rotación a medias (dentro de la transacción de quien llama): la baliza nueva se
 * borra (su token deja de existir) y su colocación se cierra sin haberse puesto. La vigente
 * no se toca. false si no había ninguna.
 */
export async function cancelarRotacion(
	tx: Tx,
	quien: string,
	trampa: string,
	ahora = new Date()
): Promise<boolean> {
	const r = await rotacionEnCurso(tx, trampa);
	if (!r) return false;
	await tx
		.delete(s.balizas)
		.where(and(eq(s.balizas.trampa, trampa), eq(s.balizas.rotacion, 'nueva')));
	await tx
		.update(s.colocaciones)
		.set({ estado: 'retirada', retirada: ahora, retiradaPor: 'rotacion-cancelada' })
		.where(eq(s.colocaciones.id, r.colocacion.id));
	await tx.insert(s.auditoria).values({
		quien,
		accion: 'decoy rotation cancelled',
		detalle: { id: trampa, colocacion: r.colocacion.id, anterior: r.colocacion.sustituye }
	});
	return true;
}

/* «Cancel rotation», en su propia transacción. */
export async function cancelarRotacionManual(
	quien: string,
	trampa: string
): Promise<'cancelada' | 'no-existe' | 'sin-rotacion'> {
	return db.transaction(async (tx: Tx) => {
		const [t] = await tx
			.select({ id: s.trampas.id })
			.from(s.trampas)
			.where(eq(s.trampas.id, trampa))
			.for('update');
		if (!t) return 'no-existe';
		return (await cancelarRotacion(tx, quien, trampa)) ? 'cancelada' : 'sin-rotacion';
	});
}

/*
 * Cada minuto (vigilarColocaciones): los tokens anteriores cuya gracia ha pasado se borran,
 * con su línea en la auditoría. Devuelve cuántos.
 */
export async function retirarTokensAnteriores(ahora = new Date()): Promise<number> {
	return db.transaction(async (tx: Tx) => {
		const viejas = await tx
			.delete(s.balizas)
			.where(and(eq(s.balizas.rotacion, 'anterior'), lte(s.balizas.retirarEl, ahora)))
			.returning({ trampa: s.balizas.trampa, retirarEl: s.balizas.retirarEl });
		if (viejas.length)
			await tx.insert(s.auditoria).values(
				viejas.map((v) => ({
					quien: QUIEN_ROTACION,
					accion: 'previous decoy token retired',
					detalle: { id: v.trampa, hasta: v.retirarEl?.toISOString() ?? null }
				}))
			);
		return viejas.length;
	});
}

/*
 * Lo que la ficha enseña de la rotación de una trampa: la que está en curso (con sus pasos y
 * qué se puede descargar) y, si ya se confirmó, hasta cuándo avisa aún el token anterior.
 */
export async function rotacionFicha(trampa: string, bd: Bd = db) {
	const r = await rotacionEnCurso(bd, trampa);
	const [anterior] = await bd
		.select({ retirarEl: s.balizas.retirarEl })
		.from(s.balizas)
		.where(and(eq(s.balizas.trampa, trampa), eq(s.balizas.rotacion, 'anterior')));
	const vieja = r?.colocacion.sustituye
		? (
				await bd
					.select({ ubicacion: s.colocaciones.ubicacion, sha256: s.colocaciones.sha256 })
					.from(s.colocaciones)
					.where(
						and(
							eq(s.colocaciones.id, r.colocacion.sustituye),
							inArray(s.colocaciones.estado, ['colocada', 'perdida'])
						)
					)
			)[0]
		: undefined;
	const script =
		r?.baliza?.fichero && vieja?.sha256 && r.baliza.sha256
			? formatoDeRotacion(vieja.ubicacion)
			: null;
	return {
		enCurso: r
			? {
					colocacion: r.colocacion.id,
					sustituye: r.colocacion.sustituye,
					empezada: r.colocacion.creado.toISOString(),
					graciaHasta: r.colocacion.graciaHasta?.toISOString() ?? null,
					ubicacion: vieja?.ubicacion ?? r.colocacion.ubicacion,
					shaAnterior: vieja?.sha256 ?? null,
					shaNuevo: r.baliza?.sha256 ?? null,
					descargable: !!r.baliza?.fichero,
					nombre: r.baliza?.nombre ?? null,
					/* La URL nueva, para las de nube que se pegan en un portal. */
					url: r.baliza?.fichero ? null : (r.baliza?.url ?? null),
					/* El script que sustituye el fichero en su sitio, si la ruta lo permite. */
					script,
					pasos: r.colocacion.pasos ?? null
				}
			: null,
		anteriorHasta: anterior?.retirarEl?.toISOString() ?? null
	};
}
export type RotacionFicha = Awaited<ReturnType<typeof rotacionFicha>>;

/* ------------------------------------------------------- el script de sustituir */

/*
 * En qué lenguaje se puede sustituir el fichero en su sitio: PowerShell para una ruta de
 * Windows (C:\…, \\servidor\recurso\…), sh para una absoluta de Unix. null si la ruta no es
 * absoluta (no se apuntó, o es solo un nombre) o lleva caracteres de control: entonces solo
 * hay pasos. Puro.
 */
export function formatoDeRotacion(ubicacion: string): 'ps1' | 'sh' | null {
	// eslint-disable-next-line no-control-regex
	if (!ubicacion || /[\u0000-\u001f\u007f]/.test(ubicacion)) return null;
	if (/^[A-Za-z]:\\[^\\]/.test(ubicacion) || /^\\\\[^\\]+\\[^\\]+\\/.test(ubicacion)) return 'ps1';
	if (/^\/[^/]/.test(ubicacion) && !ubicacion.endsWith('/')) return 'sh';
	return null;
}

const comillaPs = (v: string) => `'${v.replaceAll("'", "''")}'`;
const comillaSh = (v: string) => `'${v.replaceAll("'", "'\\''")}'`;

export type DatosScriptRotacion = {
	trampa: string;
	colocacion: string;
	ubicacion: string;
	shaAnterior: string;
	shaNuevo: string;
	/* El fichero nuevo, en base64. */
	contenido: string;
	generado: string;
};

/*
 * El script que sustituye la copia colocada por la nueva, en su sitio y solo si sigue siendo
 * la nuestra: si el fichero de la ruta no existe, o su SHA-256 no es el de lo que se colocó,
 * no toca nada y sale con error. El fichero nuevo va dentro (base64), se escribe al lado, se
 * comprueba su SHA-256 y solo entonces sustituye al viejo, con la fecha de este (para que no
 * llame la atención). null si la ruta no lo permite (formatoDeRotacion). Puro.
 */
export function scriptRotacion(formato: 'ps1' | 'sh', v: DatosScriptRotacion): string | null {
	if (formatoDeRotacion(v.ubicacion) !== formato) return null;
	if (!/^[0-9a-f]{64}$/.test(v.shaAnterior) || !/^[0-9a-f]{64}$/.test(v.shaNuevo)) return null;
	if (!/^[A-Za-z0-9+/=]*$/.test(v.contenido)) return null;
	const cabecera = [
		`Sugardaddy: rotate the decoy "${v.trampa}" in place.`,
		`Placement ${v.colocacion}, generated ${v.generado}.`,
		'It replaces the file only if it is still the one Sugardaddy placed (same SHA-256),',
		'and changes nothing otherwise. Then click "I have replaced it" in the console.'
	].map((linea) => linea.replace(/[\p{Cc}\u2028\u2029]+/gu, ' '));
	if (formato === 'ps1') {
		return [
			...cabecera.map((l) => `# ${l}`),
			"$ErrorActionPreference = 'Stop'",
			`$ruta = ${comillaPs(v.ubicacion)}`,
			`$anterior = ${comillaPs(v.shaAnterior)}`,
			`$nuevo = ${comillaPs(v.shaNuevo)}`,
			`$contenido = ${comillaPs(v.contenido)}`,
			'if (-not (Test-Path -LiteralPath $ruta -PathType Leaf)) {',
			'  Write-Error "Not found: $ruta. Nothing was changed. If it was moved or deleted, follow the steps in the console instead."',
			'  exit 2',
			'}',
			'$actual = (Get-FileHash -LiteralPath $ruta -Algorithm SHA256).Hash.ToLowerInvariant()',
			'if ($actual -ne $anterior) {',
			'  Write-Error "The file at $ruta is not the one Sugardaddy placed (its SHA-256 does not match). Nothing was changed."',
			'  exit 3',
			'}',
			"$tmp = $ruta + '.sd-rotate'",
			'[IO.File]::WriteAllBytes($tmp, [Convert]::FromBase64String($contenido))',
			'if ((Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash.ToLowerInvariant() -ne $nuevo) {',
			'  Remove-Item -LiteralPath $tmp -Force',
			'  Write-Error "The new copy did not write correctly. Nothing was changed."',
			'  exit 4',
			'}',
			'$fecha = (Get-Item -LiteralPath $ruta).LastWriteTime',
			'Move-Item -LiteralPath $tmp -Destination $ruta -Force',
			'(Get-Item -LiteralPath $ruta).LastWriteTime = $fecha',
			'Write-Output "Replaced $ruta with the new copy. Now confirm the rotation in the console."',
			''
		].join('\r\n');
	}
	return [
		'#!/bin/sh',
		...cabecera.map((l) => `# ${l}`),
		'set -eu',
		`ruta=${comillaSh(v.ubicacion)}`,
		`anterior=${comillaSh(v.shaAnterior)}`,
		`nuevo=${comillaSh(v.shaNuevo)}`,
		`contenido=${comillaSh(v.contenido)}`,
		'resumen() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d" " -f1; else shasum -a 256 "$1" | cut -d" " -f1; fi; }',
		'if [ ! -f "$ruta" ]; then',
		'  echo "Not found: $ruta. Nothing was changed. If it was moved or deleted, follow the steps in the console instead." >&2',
		'  exit 2',
		'fi',
		'if [ "$(resumen "$ruta")" != "$anterior" ]; then',
		'  echo "The file at $ruta is not the one Sugardaddy placed (its SHA-256 does not match). Nothing was changed." >&2',
		'  exit 3',
		'fi',
		'tmp="$ruta.sd-rotate"',
		'printf "%s" "$contenido" | base64 -d > "$tmp"',
		'if [ "$(resumen "$tmp")" != "$nuevo" ]; then',
		'  rm -f "$tmp"',
		'  echo "The new copy did not write correctly. Nothing was changed." >&2',
		'  exit 4',
		'fi',
		'touch -r "$ruta" "$tmp"',
		'chmod --reference="$ruta" "$tmp" 2>/dev/null || true',
		'mv -f "$tmp" "$ruta"',
		'echo "Replaced $ruta with the new copy. Now confirm the rotation in the console."',
		''
	].join('\n');
}

/*
 * El script de sustituir de la rotación en curso de una trampa, para descargarlo, con su
 * línea en la auditoría. null si no hay rotación o su ruta o su artefacto no lo permiten.
 */
export async function descargarScriptRotacion(
	quien: string,
	trampa: string,
	formato: 'ps1' | 'sh'
): Promise<{ nombre: string; tipo: string; contenido: Uint8Array } | null> {
	const r = await rotacionEnCurso(db, trampa);
	if (!r?.baliza?.fichero || !r.baliza.sha256 || !r.colocacion.sustituye) return null;
	const [vieja] = await db
		.select({ ubicacion: s.colocaciones.ubicacion, sha256: s.colocaciones.sha256 })
		.from(s.colocaciones)
		.where(eq(s.colocaciones.id, r.colocacion.sustituye));
	const [t] = await db
		.select({ nombre: s.trampas.nombre })
		.from(s.trampas)
		.where(eq(s.trampas.id, trampa));
	if (!vieja?.sha256 || !t) return null;
	const texto = scriptRotacion(formato, {
		trampa: t.nombre,
		colocacion: r.colocacion.id,
		ubicacion: vieja.ubicacion,
		shaAnterior: vieja.sha256,
		shaNuevo: r.baliza.sha256,
		contenido: r.baliza.fichero,
		generado: new Date().toISOString()
	});
	if (!texto) return null;
	await db.insert(s.auditoria).values({
		quien,
		accion: 'rotation script downloaded',
		detalle: { id: trampa, colocacion: r.colocacion.id, formato, sha256: r.baliza.sha256 }
	});
	return {
		nombre: `rotate-${trampa}.${formato}`,
		tipo: formato === 'ps1' ? 'text/plain; charset=utf-8' : 'text/x-shellscript; charset=utf-8',
		contenido: new TextEncoder().encode(texto)
	};
}

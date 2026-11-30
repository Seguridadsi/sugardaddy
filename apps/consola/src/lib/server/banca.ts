/*
 * El perfil bancario de la consola (plan de fortificación §4.3, §4.4): un botón
 * en Ajustes → General que deja de una vez las tres cosas que pide un banco, y
 * que se pueden cambiar después una a una:
 *
 * 1. la política de actualización: aprobación manual y 72 horas de retardo
 *    (politica-actualizacion.ts);
 * 2. el soporte de SeguridadSI justo a tiempo: cada petición aprobada, 4 horas
 *    como mucho, sin renovar y cerrado al salir (soporte.ts);
 * 3. la separación de funciones con las credenciales: un administrador no
 *    revela credenciales capturadas aunque tenga el rol `credenciales`
 *    (lib/permisos.ts → separarCredenciales, aplicado en hooks.server.ts);
 * 4. el cortafuegos estricto de la máquina (anfitrion.ts), que el perfil deja
 *    encendido aunque ya lo estuviera de serie.
 *
 * Cada cambio queda en la auditoría con quién lo hizo.
 */
import { eq, like } from 'drizzle-orm';
import { db, schema as s } from './db';
import { auditar } from './consultas';
import { esBanca, POLITICA_BANCA } from '$lib/politica-actualizacion';
import { guardarPoliticaActualizacion, politicaActualizacion } from './politica-actualizacion';
import { fijarPosturaSoporte, posturaSoporte } from './soporte';

const CLAVE = 'separacion-credenciales';
type Ajuste = { activa: boolean; por: string; cuando: string };

/*
 * Se lee en cada petición (hooks.server.ts): en memoria unos segundos. Al
 * cambiarla desde esta consola se refresca en el acto; desde otro proceso, como
 * mucho en CACHE_MS.
 */
const CACHE_MS = 10_000;
let cache: { activa: boolean; hasta: number } | null = null;

export async function separacionCredenciales(ahora = Date.now()): Promise<boolean> {
	if (cache && cache.hasta > ahora) return cache.activa;
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE));
	const activa = (f?.valor as Ajuste | undefined)?.activa === true;
	cache = { activa, hasta: ahora + CACHE_MS };
	return activa;
}

export async function fijarSeparacion(
	quien: string,
	activa: boolean,
	extra: Record<string, unknown> = {}
) {
	cache = null;
	/* Encenderla (o que ya lo esté) deja sin efecto una petición de apagarla. */
	if (activa) await db.delete(s.ajustes).where(eq(s.ajustes.clave, CLAVE_APAGAR));
	if ((await separacionCredenciales()) === activa) return false;
	const valor: Ajuste = { activa, por: quien, cuando: new Date().toISOString() };
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	cache = null;
	await auditar(
		quien,
		activa
			? 'credential role separation turned on: administrators cannot reveal credentials'
			: 'credential role separation turned off',
		{ activa, ...extra }
	);
	return true;
}

/*
 * Apagar la separación lo deciden dos personas (hallazgo 1 de la auditoría de
 * código del 2026-11-27, ZC-3): un administrador lo pide y otro, con otro
 * correo, lo confirma antes de PLAZO_APAGAR_MS. Sin eso, el mismo administrador
 * al que se quiere separar la apagaba con un botón. Encenderla, al momento.
 */
const CLAVE_APAGAR = 'separacion-credenciales.apagar';
export const PLAZO_APAGAR_MS = 24 * 60 * 60_000;
type PeticionApagar = { por: string; cuando: string };

export async function peticionApagarSeparacion(ahora = Date.now()): Promise<PeticionApagar | null> {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE_APAGAR));
	const p = f?.valor as PeticionApagar | undefined;
	if (!p?.por || !p.cuando || Date.parse(p.cuando) + PLAZO_APAGAR_MS < ahora) return null;
	return p;
}

const mismaPersona = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

/*
 * Lo que hace el botón de apagar: la primera persona lo pide; otra lo confirma
 * y entonces se apaga. Quien pidió no puede confirmar su propia petición.
 */
export async function apagarSeparacion(
	quien: string
): Promise<'ya-apagada' | 'pedida' | 'esperando-a-otra' | 'apagada'> {
	if (!(await separacionCredenciales(0))) return 'ya-apagada';
	const p = await peticionApagarSeparacion();
	if (!p) {
		const valor: PeticionApagar = { por: quien, cuando: new Date().toISOString() };
		await db
			.insert(s.ajustes)
			.values({ clave: CLAVE_APAGAR, valor })
			.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
		await auditar(quien, 'credential role separation turn-off requested', {
			hasta: new Date(Date.now() + PLAZO_APAGAR_MS).toISOString()
		});
		return 'pedida';
	}
	if (mismaPersona(p.por, quien)) return 'esperando-a-otra';
	await db.delete(s.ajustes).where(eq(s.ajustes.clave, CLAVE_APAGAR));
	await fijarSeparacion(quien, false, { pedida: p.por });
	return 'apagada';
}

/*
 * Dar el rol `credenciales` con la separación encendida también lo deciden dos
 * personas (hallazgo 1, la parte de usuarios): si no, el administrador crea un
 * usuario sin admin con ese rol, o se lo da a otro que controla, y entra con él.
 * Un administrador lo pide y otro, con otro correo, lo confirma antes de
 * PLAZO_APAGAR_MS. Mientras tanto el usuario se queda con el resto de sus roles.
 */
const PREFIJO_DAR = 'separacion-credenciales.dar:';
type PeticionDar = { por: string; cuando: string; usuario: string };

export async function peticionesDarCredenciales(
	ahora = Date.now()
): Promise<Map<string, PeticionDar>> {
	const filas = await db
		.select()
		.from(s.ajustes)
		.where(like(s.ajustes.clave, `${PREFIJO_DAR}%`));
	const r = new Map<string, PeticionDar>();
	for (const f of filas) {
		const p = f.valor as PeticionDar | undefined;
		if (!p?.por || !p.cuando || Date.parse(p.cuando) + PLAZO_APAGAR_MS < ahora) continue;
		r.set(f.clave.slice(PREFIJO_DAR.length), p);
	}
	return r;
}

/*
 * La primera persona lo pide; otra lo confirma y entonces quien llama da el rol.
 * Quien pidió no puede confirmar su propia petición.
 */
export async function darCredenciales(
	quien: string,
	id: string,
	usuario: string
): Promise<'pedida' | 'esperando-a-otra' | 'confirmada'> {
	const p = (await peticionesDarCredenciales()).get(id);
	if (p && mismaPersona(p.por, quien)) return 'esperando-a-otra';
	if (p) {
		await db.delete(s.ajustes).where(eq(s.ajustes.clave, PREFIJO_DAR + id));
		await auditar(quien, 'credential viewer role confirmed', { usuario, pedida: p.por });
		return 'confirmada';
	}
	const valor: PeticionDar = { por: quien, cuando: new Date().toISOString(), usuario };
	await db
		.insert(s.ajustes)
		.values({ clave: PREFIJO_DAR + id, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	await auditar(quien, 'credential viewer role requested', {
		usuario,
		hasta: new Date(Date.now() + PLAZO_APAGAR_MS).toISOString()
	});
	return 'pedida';
}

export async function olvidarPeticionDar(id: string) {
	await db.delete(s.ajustes).where(eq(s.ajustes.clave, PREFIJO_DAR + id));
}

export async function estadoBanca() {
	const [politica, soporte, separacion, apagar] = await Promise.all([
		politicaActualizacion(),
		posturaSoporte(),
		separacionCredenciales(0),
		peticionApagarSeparacion()
	]);
	const partes = {
		politica: esBanca(politica),
		soporte: soporte === 'banca',
		separacion
	};
	return {
		...partes,
		completo: partes.politica && partes.soporte && partes.separacion,
		/* Quién pidió apagar la separación y cuándo, si espera a otra persona. */
		apagarPedida: separacion ? apagar : null
	};
}

/* El botón: las tres a la vez. Devuelve cuáles ha cambiado. */
export async function aplicarPerfilBanca(quien: string) {
	const antes = await estadoBanca();
	const cambios: string[] = [];
	/* La ventana horaria que tuviera se queda: el perfil fija el modo y el retardo. */
	if (
		!antes.politica &&
		(await (async () => {
			const ahora = await politicaActualizacion();
			return guardarPoliticaActualizacion(quien, {
				...ahora,
				modo: POLITICA_BANCA.modo,
				retardoHoras: Math.max(POLITICA_BANCA.retardoHoras, ahora.retardoHoras)
			});
		})())
	)
		cambios.push('update policy');
	if (await fijarPosturaSoporte(quien, 'banca')) cambios.push('support access');
	if (await fijarSeparacion(quien, true)) cambios.push('credential role separation');
	/* El cortafuegos estricto de la máquina (anfitrion.ts). Import dinámico: anfitrion lee estadoBanca. */
	if (await (await import('./anfitrion')).encenderEstricto(quien))
		cambios.push('strict host firewall');
	if (cambios.length) await auditar(quien, 'banking profile applied', { cambios });
	return cambios;
}

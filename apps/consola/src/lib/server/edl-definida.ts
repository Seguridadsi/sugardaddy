// SPDX-License-Identifier: AGPL-3.0-only
/*
 * La lista dinámica (EDL) que leen los firewalls también es un actuador: sirve vacía hasta
 * que el cliente la enciende a propósito (ajuste `respuesta-edl`). Es la mitad de la
 * «respuesta definida» (respuesta/definida.ts) que usan pantallas abiertas (Lists, el perfil
 * de una IP y la propia EDL), por eso no vive bajo respuesta/.
 * docs/diseno/actuadores-respuesta-definida.md tiene el inventario de caminos.
 */
import { eq } from 'drizzle-orm';
import { db, schema as s } from './db';

const CLAVE_EDL = 'respuesta-edl';
type AjusteEdl = { activa: boolean; quien?: string; cuando?: string; pausadaPorRegla?: boolean };

const ajusteEdl = async () => {
	const [f] = await db.select().from(s.ajustes).where(eq(s.ajustes.clave, CLAVE_EDL));
	return (f?.valor as AjusteEdl | undefined) ?? null;
};

/* ¿Ha encendido el cliente la lista que leen sus firewalls? Sin el ajuste, no. */
export const edlDefinida = async () => !!(await ajusteEdl())?.activa;

/* El estado entero del ajuste, para la pantalla (quién y cuándo, y si venía sirviendo antes). */
export const estadoEdl = async () => {
	const a = await ajusteEdl();
	return {
		activa: !!a?.activa,
		quien: a?.quien ?? null,
		cuando: a?.cuando ?? null,
		pausadaPorRegla: !!a?.pausadaPorRegla
	};
};

export async function definirEdl(activa: boolean, quien: string) {
	const antes = await ajusteEdl();
	const valor: AjusteEdl = {
		activa,
		quien,
		cuando: new Date().toISOString(),
		pausadaPorRegla: antes?.pausadaPorRegla && !activa
	};
	await db
		.insert(s.ajustes)
		.values({ clave: CLAVE_EDL, valor })
		.onConflictDoUpdate({ target: s.ajustes.clave, set: { valor } });
	await db.insert(s.auditoria).values({
		quien,
		accion: activa ? 'Firewall feed (EDL) turned on' : 'Firewall feed (EDL) turned off',
		detalle: { activa }
	});
}

/* Lo que sirve la lista dinámica: vacío mientras el cliente no la haya definido. */
export async function edlServido(clase: 'ip' | 'dominios'): Promise<string[]> {
	if (!(await edlDefinida())) return [];
	/* Importado aquí: inteligencia arrastra consultas, y el motor importa este fichero. */
	const { edl, edlDominios } = await import('./inteligencia');
	return clase === 'ip' ? edl() : edlDominios();
}

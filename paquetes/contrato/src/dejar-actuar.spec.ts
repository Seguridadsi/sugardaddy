// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

/*
 * «Cortar pronto / Dejar actuar» (ArtexPot, idea 10; docs/diseno/artexpot-nebusec.md):
 * el mismo ajuste en cada trampa que lo tiene, con el mismo nombre, las mismas
 * opciones y «Dejar actuar» de serie, para que el cliente lo reconozca en
 * cualquier trampa de alta interacción. Lo que hace en cada una lo cuenta su
 * descripción.
 */

const raiz = join(import.meta.dirname, '../../..');
const trampas = readdirSync(join(raiz, 'modulos/trampas')).filter((id) =>
	existsSync(join(raiz, 'modulos/trampas', id, 'trampa.yaml'))
);
const conAjuste = trampas.flatMap((id) => {
	const m = parse(readFileSync(join(raiz, 'modulos/trampas', id, 'trampa.yaml'), 'utf8'));
	const p = m?.parametros?.properties?.dejarActuar ?? m?.parametros?.dejarActuar;
	return p ? [{ id, p }] : [];
});

describe('ajuste «Cortar pronto / Dejar actuar»', () => {
	// En el árbol Community no está web-vulnerable (es de Cloud): se exige
	// cada una solo si su carpeta está.
	it('lo tienen las trampas de alta interacción', () => {
		const deben = ['cowrie', 'web-vulnerable', 'portal-agentes', 'git', 'mysql'].filter((id) =>
			trampas.includes(id)
		);
		expect(deben.length).toBeGreaterThan(0);
		expect(conAjuste.map((t) => t.id)).toEqual(expect.arrayContaining(deben));
	});

	it.each(conAjuste)('$id: mismo nombre, opciones y «Dejar actuar» de serie', ({ p }) => {
		expect(p.title).toBe('When the attacker gets in');
		expect(p.enum).toEqual(['si', 'no']);
		expect(p['x-opciones']).toEqual({ si: 'Let it act', no: 'Cut it short' });
		expect(p.default).toBe('si');
		expect(p.description?.length).toBeGreaterThan(40);
	});
});

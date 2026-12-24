// SPDX-License-Identifier: AGPL-3.0-only
import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { avisoMarcaExpuesta, MODULOS_CON_MARCA } from './marca-fabricante.ts';

describe('avisoMarcaExpuesta', () => {
	it('avisa de una trampa con marca de fabricante de cara a internet', () => {
		const a = avisoMarcaExpuesta('nas', 'perimetro-web');
		expect(a?.codigo).toBe('marca.expuesta-internet');
		expect(a?.texto).toMatch(/internet/i);
	});
	it('no avisa dentro de la red, aislada, sin entorno ni en una trampa sin marca', () => {
		expect(avisoMarcaExpuesta('nas', 'dentro')).toBeNull();
		expect(avisoMarcaExpuesta('nas', 'aislada')).toBeNull();
		expect(avisoMarcaExpuesta('nas', null)).toBeNull();
		expect(avisoMarcaExpuesta('erp-pyme', 'perimetro-web')).toBeNull();
	});
	it('la lista coincide con las fichas que dicen «not affiliated»', () => {
		const dir = new URL('../../../../modulos/trampas/', import.meta.url);
		const conTexto = readdirSync(dir).filter((id) => {
			try {
				return /not affiliated/i.test(readFileSync(new URL(`${id}/trampa.yaml`, dir), 'utf8'));
			} catch {
				return false;
			}
		});
		/* Community no lleva las trampas de pago: se compara con las que hay en el árbol. */
		const hay = new Set(readdirSync(dir));
		expect(MODULOS_CON_MARCA.filter((m) => hay.has(m)).sort()).toEqual(conTexto.sort());
	});
});

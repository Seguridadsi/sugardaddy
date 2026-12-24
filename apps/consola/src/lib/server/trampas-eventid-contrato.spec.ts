// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Contrato entre el código de cada trampa y su trampa.yaml (aud. 27-nov #81):
 * todo `eventid` que el Go escribe tiene que estar en senal.eventos.accion.valores;
 * si no, el sensor no sabe qué gravedad darle y el evento se pierde sin avisar.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const trampas = join(process.cwd(), '../../modulos/trampas');

function eventidDelCodigo(dir: string, prefijos: Set<string>): Set<string> {
	const fuente = join(dir, 'imagen/fuente');
	const ids = new Set<string>();
	let ficheros: string[] = [];
	try {
		ficheros = readdirSync(fuente).filter((f) => f.endsWith('.go') && !f.endsWith('_test.go'));
	} catch {
		return ids;
	}
	const general = new RegExp(`"((?:${[...prefijos].join('|')})\\.[A-Za-z0-9_.-]+)"`, 'g');
	for (const f of ficheros) {
		const src = readFileSync(join(fuente, f), 'utf8');
		for (const m of src.matchAll(/EventID:\s*"([^"]+)"/g)) ids.add(m[1]);
		for (const m of src.matchAll(general)) ids.add(m[1]);
	}
	return ids;
}

describe('eventid del código frente a trampa.yaml', () => {
	let hay = 0;
	for (const d of readdirSync(trampas)) {
		let y: any;
		try {
			y = parse(readFileSync(join(trampas, d, 'trampa.yaml'), 'utf8'));
		} catch {
			continue;
		}
		const accion = y?.senal?.eventos?.accion;
		if (accion?.campo !== 'eventid' || !accion.valores) continue;
		hay++;
		it(`${d}: todo eventid del código está en accion.valores`, () => {
			const declarados = new Set(Object.keys(accion.valores));
			const prefijos = new Set([...declarados].map((v) => v.split('.')[0]));
			const faltan = [...eventidDelCodigo(join(trampas, d), prefijos)].filter(
				// `<prefijo>.log.*`: avisos internos del registro acotado, no del atacante.
				(id) => !declarados.has(id) && !/^[a-z]+\.log\./.test(id)
			);
			expect(faltan).toEqual([]);
		});
	}
	/* En Community no queda ninguna trampa con eventid (todas son de pago). */
	it.skipIf(hay === 0)('hay trampas con eventid que comparar', () => {
		expect(hay).toBeGreaterThan(0);
	});
});

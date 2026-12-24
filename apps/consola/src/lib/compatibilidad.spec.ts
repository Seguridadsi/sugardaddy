// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
	avisoDeCompatibilidad,
	avisoDeVersion,
	cumpleMinimo,
	PROTOCOLO_SENSOR,
	VERSION_MINIMA_AGENTE
} from './compatibilidad';

describe('compatibilidad entre la consola y sus agentes', () => {
	it('cumpleMinimo: la mínima y las posteriores sí, las anteriores no, lo que no se sabe es null', () => {
		const [a, b, c] = VERSION_MINIMA_AGENTE.split('.').map(Number);
		expect(cumpleMinimo(VERSION_MINIMA_AGENTE)).toBe(true);
		expect(cumpleMinimo(`${a}.${b}.${c! + 1}`)).toBe(true);
		expect(cumpleMinimo(`${a! + 1}.0.0`)).toBe(true);
		expect(cumpleMinimo(`${a}.${b! - 1}.99`)).toBe(false);
		expect(cumpleMinimo('0.1.0')).toBe(false);
		expect(cumpleMinimo('dev')).toBeNull();
		expect(cumpleMinimo(null)).toBeNull();
		expect(cumpleMinimo(undefined)).toBeNull();
	});
	it('el protocolo es un número entero positivo', () => {
		expect(Number.isInteger(PROTOCOLO_SENSOR) && PROTOCOLO_SENSOR >= 1).toBe(true);
	});
	it('la mínima es la misma que exige el instalador (si está el árbol de despliegue)', () => {
		const etapa1 = join(import.meta.dirname, '../../../../despliegue/nodo/etapa1.sh');
		if (!existsSync(etapa1)) return;
		const m = /^SD_VERSION_MINIMA='([^']*)'$/m.exec(readFileSync(etapa1, 'utf8'));
		expect(m?.[1]).toBe(VERSION_MINIMA_AGENTE);
	});
	it('avisoDeVersion: solo un agente por debajo de la mínima, en inglés profesional y sin rechazar nada', () => {
		const aviso = avisoDeVersion('0.30.1');
		expect(aviso?.titulo).toBe(
			`agent v0.30.1 is below the minimum supported version (v${VERSION_MINIMA_AGENTE})`
		);
		expect(aviso?.detalle).toContain('keeps working and sending events');
		expect(aviso?.detalle).toContain(`Update it to v${VERSION_MINIMA_AGENTE} or later`);
		expect(avisoDeVersion(VERSION_MINIMA_AGENTE)).toBeNull();
		expect(avisoDeVersion('99.0.0')).toBeNull();
		/* Sin versión o con una que no se lee, no se sabe: no se avisa. */
		expect(avisoDeVersion(null)).toBeNull();
		expect(avisoDeVersion('dev')).toBeNull();
		/* Un sensor retirado ya no importa. */
		expect(avisoDeVersion('0.30.1', true)).toBeNull();
	});
	it('la lista de Sensors muestra ese aviso', () => {
		const pagina = readFileSync(
			join(import.meta.dirname, '../routes/sensors/+page.svelte'),
			'utf8'
		);
		expect(pagina).toContain("import { avisoDeVersion } from '#lib/compatibilidad.ts'");
		expect(pagina).toContain('avisoDeVersion(x.versionAgente');
	});
	it('avisoDeCompatibilidad: solo con valor false, en inglés, sin rechazar nada y con motivos conocidos y no', () => {
		expect(avisoDeCompatibilidad(undefined)).toBeNull();
		expect(avisoDeCompatibilidad({ valor: true })).toBeNull();
		expect(avisoDeCompatibilidad({ valor: 'false', motivo: 'compat.below-minimum' })).toBeNull();
		expect(
			avisoDeCompatibilidad({ valor: false, motivo: 'compat.below-minimum' }, true)
		).toBeNull();
		const v = avisoDeCompatibilidad({ valor: false, motivo: 'compat.below-minimum' });
		expect(v?.titulo).toContain(`v${VERSION_MINIMA_AGENTE}`);
		expect(
			avisoDeCompatibilidad({ valor: false, motivo: 'compat.protocol-differs' })?.titulo
		).toContain('different protocol');
		const raro = avisoDeCompatibilidad({ valor: false, motivo: 'compat.otra-cosa' });
		expect(raro?.motivo).toBe('compat.otra-cosa');
		expect(raro?.detalle).toContain('keeps working and sending events');
		expect(avisoDeCompatibilidad({ valor: false })?.motivo).toBe('compat.desconocido');
	});
});

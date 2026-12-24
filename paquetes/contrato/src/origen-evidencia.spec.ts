// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { leerHoneycosa, origenEvidencia, type Honeycosa, type Via } from './index.ts';

const raiz = join(import.meta.dirname, '../../..');
/* Community no lleva los módulos de pago: allí solo se comprueban los que viajan. */
const esta = (ruta: string) => existsSync(join(raiz, 'modulos', ruta, 'trampa.yaml'));

function modulo(ruta: string): Honeycosa {
	const r = leerHoneycosa(readFileSync(join(raiz, 'modulos', ruta, 'trampa.yaml'), 'utf8'));
	if (!r.ok) throw new Error(r.errores.join('\n'));
	return r.valor;
}

/* Una honeycosa mínima con una vía por fuente, para no depender del catálogo. */
function con(fuente: Via['senal']['fuente'], evidencia?: 'auditoria-nube'): Honeycosa {
	const base = modulo('trampas/cowrie');
	return {
		...base,
		senal: { ...base.senal, ...(evidencia ? { evidencia } : {}) },
		vias: [{ ...base.vias[0]!, id: 'v', senal: { fuente } }]
	};
}

describe('origenEvidencia: de dónde sale la prueba de un evento', () => {
	it('una trampa nuestra que lo ve: directa', () => {
		expect(origenEvidencia(modulo('trampas/cowrie'), 'contenedor')).toBe('directa');
		expect(
			origenEvidencia(
				con({ tipo: 'trampa', trampa: 'x', marca: { campo: 'origen.ip', igual: '1' } }),
				'v'
			)
		).toBe('directa');
	});
	it('el registro del sistema: registro-destino; el fichero de eventos de una trampa nuestra, directa', () => {
		expect(origenEvidencia(con({ tipo: 'registros', canal: 'windows-eventos' }), 'v')).toBe(
			'registro-destino'
		);
		expect(origenEvidencia(con({ tipo: 'fichero', ruta: '/x' }), 'v')).toBe('directa');
	});
	it('un conector de nube: auditoria-nube', () => {
		expect(origenEvidencia(con({ tipo: 'conector', conexion: 'aws' }), 'v')).toBe('auditoria-nube');
	});
	it('un relé: directa salvo que el módulo declare lo contrario', () => {
		expect(origenEvidencia(con({ tipo: 'rele' }), 'v')).toBe('directa');
		expect(origenEvidencia(con({ tipo: 'rele' }, 'auditoria-nube'), 'v')).toBe('auditoria-nube');
	});
	it('sin vía conocida: directa', () => {
		expect(origenEvidencia(modulo('trampas/cowrie'), null)).toBe('directa');
		expect(origenEvidencia(modulo('trampas/cowrie'), 'no-existe')).toBe('directa');
	});
	it('los módulos de vigía y de nube declaran su origen real', () => {
		for (const m of [
			'ficheros/centinela-ransomware',
			'ficheros/keepass-cebo',
			'ficheros/sysvol-cebo',
			'ficheros/carpeta-cebo',
			'ficheros/kerberoast-cebo',
			'ficheros/usuario-ad-cebo',
			'ficheros/laps-cebo'
		].filter(esta))
			expect(modulo(m).senal.evidencia, m).toBe('registro-destino');
		for (const m of ['nube/aws-clave-cebo', 'nube/azure-spn-cebo', 'nube/app-saml'].filter(esta))
			expect(modulo(m).senal.evidencia, m).toBe('auditoria-nube');
	});
});

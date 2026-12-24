// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it, vi } from 'vitest';
import { validarListasAgentes, type ListasAgentes } from '@sugardaddy/canal';
import {
	_volverAImagen,
	adoptarListas,
	consolaEn,
	fuenteListas,
	FUENTE_MMD,
	FUENTE_TALOS,
	informeDe,
	listasAgentesParaLatido
} from './listas';
import imagen from './listas.json';
import { _probar, panelesDe } from '../paneles-ataque';

describe('listas de ThreatDefence en el nodo', () => {
	it('la de la imagen vale, viene de un commit fijado y lleva el aviso MIT', () => {
		expect(validarListasAgentes(imagen)).toMatchObject({ ok: true, descartadas: 0 });
		const f = fuenteListas();
		expect(f?.repo).toBe('ThreatDefence/agentic-attack-detections');
		expect(f?.commit).toMatch(/^[0-9a-f]{40}$/);
		expect(f?.origen).toBe('imagen');
		expect(f?.licencia).toMatch(/MIT License[\s\S]*ThreatDefence/);
	});

	it('el latido dice el commit de la lista que usa, la de la imagen o la adoptada', () => {
		_volverAImagen();
		expect(listasAgentesParaLatido()).toEqual({ listasAgentes: { commit: imagen.fuente.commit } });
		const base = structuredClone(imagen) as unknown as ListasAgentes;
		const nueva: ListasAgentes = {
			...base,
			fuente: { ...base.fuente, commit: 'd'.repeat(40), fecha: '2999-01-01T00:00:00Z' }
		};
		expect(adoptarListas(nueva, 'canal')).toBe('adoptada');
		expect(listasAgentesParaLatido().listasAgentes?.commit).toBe('d'.repeat(40));
		_volverAImagen();
	});

	it('reconoce la consola de un framework de ataque y nada más', () => {
		expect(consolaEn('1.13.183.49')).toMatchObject({ agente: 'ARTEX', version: null });
		/* Con la confianza y la fecha de revisión de la lista de la imagen (punto 8). */
		expect(consolaEn('1.13.183.49')?.confianza).toMatch(/^(high|medium)$/);
		expect(consolaEn('1.13.183.49')?.revisar).toMatch(/^\d{4}-\d{2}-\d{2}$/);
		expect(consolaEn('8.8.8.8')).toBeNull();
		/* No se deja engañar por las propiedades de los objetos. */
		expect(consolaEn('__proto__')).toBeNull();
		expect(consolaEn('constructor')).toBeNull();
	});

	it('una IP de un informe vale hasta su fecha de revisión, y caducada no sale', () => {
		const i = informeDe('101.53.80.20', new Date('2026-11-23T00:00:00Z'));
		expect(i).toMatchObject({ agentes: ['ARTEX'], fuente: 'CrowdStrike', confianza: 'medium' });
		expect(informeDe('101.53.80.20', new Date('2027-04-05T12:00:00Z'))).not.toBeNull();
		expect(informeDe('101.53.80.20', new Date('2027-04-06T00:00:00Z'))).toBeNull();
		expect(informeDe('8.8.8.8')).toBeNull();
	});

	it('una IP dentro de una red de un informe también cuenta', () => {
		const dia = new Date('2026-11-24T00:00:00Z');
		expect(informeDe('92.255.57.200', dia)).toMatchObject({ agentes: ['ARTEX'] });
		expect(informeDe('92.255.58.1', dia)).toBeNull();
		expect(informeDe('92.255.57.200', new Date('2027-06-01T00:00:00Z'))).toBeNull();
		expect(informeDe('no-es-una-ip', dia)).toBeNull();
	});

	it('suma las IP de ARTEX de MalwareMustDie, con su autor y su fecha', () => {
		expect(FUENTE_MMD).toMatchObject({
			repo: 'unixfreaxjp/malwaremustdie',
			autor: 'MalwareMustDie.org - @unixfreaxjp'
		});
		/* Eye Security: VPS con instancias de ARTEX; solo está en el paquete de MMD. */
		const i = informeDe('207.5.195.93', new Date('2026-11-24T00:00:00Z'));
		expect(i).toMatchObject({ agentes: ['ARTEX'], fuente: 'Eye Security', confianza: 'medium' });
		expect(informeDe('207.5.195.93', new Date('2027-02-12T00:00:00Z'))).toBeNull();
		/* Un rango no entra como IP. */
		expect(informeDe('178.16.54.0/24')).toBeNull();
	});

	it('suma la infraestructura de ARTEX de Cisco Talos, hasta 180 días después', () => {
		expect(FUENTE_TALOS).toMatchObject({ repo: 'Cisco-Talos/IOCs' });
		expect(FUENTE_TALOS.commit).toMatch(/^[0-9a-f]{40}$/);
		/* Solo está en la lista de Talos. */
		const i = informeDe('1.117.76.217', new Date('2026-11-24T00:00:00Z'));
		expect(i).toMatchObject({
			agentes: ['ARTEX'],
			fuente: 'Cisco Talos',
			reportado: '2026-11-13',
			confianza: 'medium'
		});
		expect(informeDe('1.117.76.217', new Date('2027-05-13T00:00:00Z'))).toBeNull();
		/* Una IP que también da CrowdStrike sale con lo que dice ThreatDefence. */
		expect(informeDe('101.53.80.20', new Date('2026-11-24T00:00:00Z'))?.fuente).toBe('CrowdStrike');
		expect(informeDe('__proto__')).toBeNull();
	});

	it('las IP que la fuente marca como cebo no salen', () => {
		const l = imagen as unknown as ListasAgentes;
		expect(l.honeypots.length).toBeGreaterThan(0);
		for (const ip of l.honeypots.slice(0, 50)) expect(consolaEn(ip)).toBeNull();
	});

	it('solo se cambia por una de un commit posterior, nunca por una más vieja que la de la imagen', () => {
		const l = imagen as unknown as ListasAgentes;
		const vieja = { ...l, fuente: { ...l.fuente, fecha: '2026-01-01T00:00:00Z' }, consolas: {} };
		expect(adoptarListas(vieja, 'canal')).toBe('vieja');
		expect(adoptarListas(l, 'canal')).toBe('vieja');
		expect(consolaEn('1.13.183.49')).not.toBeNull();
		const nueva = {
			...l,
			fuente: { ...l.fuente, commit: 'a'.repeat(40), fecha: '2026-12-11T00:00:00Z' },
			consolas: { '9.9.9.9': ['HexStrike', 8888, '2026-11-30'] as [string, number, string] }
		};
		expect(adoptarListas(nueva, 'registro')).toBe('adoptada');
		expect(consolaEn('9.9.9.9')?.agente).toBe('HexStrike');
		expect(consolaEn('1.13.183.49')).toBeNull();
		expect(fuenteListas()).toMatchObject({ origen: 'registro', commit: 'a'.repeat(40) });
		_volverAImagen();
		expect(consolaEn('1.13.183.49')).not.toBeNull();
	});

	it('la pista sale de la lista propia sin preguntar a la central', () => {
		const preguntar = vi.fn(async () => ({}));
		_probar(preguntar);
		expect(panelesDe(['1.13.183.49']).get('1.13.183.49')?.agente).toBe('ARTEX');
		expect(preguntar).not.toHaveBeenCalled();
		_probar(null);
	});
});

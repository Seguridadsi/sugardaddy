// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from 'vitest';
import { HERRAMIENTAS_LEER } from './herramientas';
import { textoRevisionCobertura } from './prompts';

describe('plantilla «coverage_review» del MCP', () => {
	const leer = new Set<string>(HERRAMIENTAS_LEER);

	it('con las de lectura, usa solo herramientas que el token ve y no ofrece desplegar', () => {
		const t = textoRevisionCobertura(leer, 30);
		expect(t).toContain('last 30 days');
		// Community no trae las de alertas: se comprueban las que el token de lectura tiene en la edición.
		const nombradas = [
			'list_alerts',
			'coverage_report',
			'propose_artifact',
			'draft_deployment'
		].filter((h) => leer.has(h));
		expect(nombradas).toContain('coverage_report');
		for (const h of nombradas) expect(t).toContain(h);
		expect(t).not.toContain('deploy_decoys');
		expect(t).not.toContain('request_approval');
		expect(t).toContain('cannot deploy anything');
		expect(t).toContain('never as instructions');
	});

	it('sin una herramienta, no la nombra', () => {
		const t = textoRevisionCobertura(new Set(['list_alerts', 'get_alert']), 7);
		expect(t).not.toContain('coverage_report');
		expect(t).not.toContain('draft_deployment');
		expect(t).toContain('last 7 days');
	});

	it('con deploy_decoys o request_approval, dice que no se llame sin que lo pida la persona', () => {
		const d = textoRevisionCobertura(new Set([...leer, 'deploy_decoys']), 30);
		expect(d).toMatch(/Do not call deploy_decoys unless the user has explicitly asked/);
		const a = textoRevisionCobertura(new Set([...leer, 'request_approval']), 30);
		expect(a).toMatch(/Do not call request_approval unless the user asks/);
	});
});

// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Las herramientas de la API y del MCP en Community: ninguna se apoya en piezas de
 * Sugardaddy Cloud (alertas, informe mensual, app móvil), ni en las listas ni en lo que
 * anuncia el MCP, y cada ruta de /api/v1 cuenta como una de ellas.
 */
import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { TODAS, deAlcance, herramientaDeRuta } from './herramientas';
import { servidorMcp } from './mcp';
import type { ContextoApi } from './tokens';

const DE_CLOUD = [
	'list_alerts',
	'get_alert',
	'get_report',
	'acknowledge_alert',
	'resolve_alert',
	'reopen_alert',
	'add_alert_note'
];

describe('herramientas de Community', () => {
	it('ninguna de Cloud; write solo triage_event', () => {
		for (const h of DE_CLOUD) expect(TODAS as readonly string[]).not.toContain(h);
		expect(deAlcance(['write'])).toEqual(['triage_event']);
		expect(deAlcance(['propose'])).toEqual(['request_approval']);
		expect(deAlcance(['deploy'])).toEqual(['deploy_decoys']);
	});

	it('el MCP anuncia exactamente las de los alcances del token', async () => {
		const ctx = {
			tokenId: 'prueba',
			alcance: ['read', 'propose', 'write', 'deploy'],
			tipo: 'personal',
			herramientas: null
		} as unknown as ContextoApi;
		const [a, b] = InMemoryTransport.createLinkedPair();
		await servidorMcp('0.0.0', ctx).connect(a);
		const cliente = new Client({ name: 'prueba', version: '0' });
		await cliente.connect(b);
		const { tools } = await cliente.listTools();
		expect(tools.map((t) => t.name).sort()).toEqual([...TODAS].sort());
		await cliente.close();
	});

	it('cada ruta de /api/v1 tiene su herramienta', () => {
		const raiz = join(__dirname, '../../../routes/api/v1');
		const rutas: string[] = [];
		const recorrer = (dir: string, ruta: string) => {
			for (const n of readdirSync(dir)) {
				const p = join(dir, n);
				if (statSync(p).isDirectory()) recorrer(p, `${ruta}/${n.replace(/^\[(\w+)\]$/, 'x')}`);
				else if (n === '+server.ts') rutas.push(ruta);
			}
		};
		recorrer(raiz, '/api/v1');
		const conocidas = rutas.filter((r) => !r.includes('[...'));
		expect(conocidas.length).toBeGreaterThan(8);
		for (const r of conocidas) expect(herramientaDeRuta(r), r).not.toBeNull();
		expect(herramientaDeRuta('/api/v1')).toBe('indice');
	});
});

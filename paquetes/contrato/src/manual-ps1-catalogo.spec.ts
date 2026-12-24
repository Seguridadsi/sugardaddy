// SPDX-License-Identifier: AGPL-3.0-only
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import {
	exportar,
	literalPowershell,
	renderizar,
	validarHoneycosa,
	validarParametros,
	type ContextoManual,
	type PasosGenerados
} from './index.ts';

/*
 * Todos los .ps1 que el catálogo real puede generar (las vías manual@1 en PowerShell de
 * modulos/**): colocar, retirar y probar de cada una, con los parámetros por defecto, pasan por
 * el analizador de PowerShell (Parser.ParseFile). Con pwsh en el PATH; si no, se salta y lo dice
 * el nombre de la prueba (en el Mac: un `pwsh` que llame a la imagen mcr.microsoft.com/powershell
 * con la carpeta temporal montada). Las vías con parámetros sin valor por defecto no se pueden
 * generar sin que alguien los elija: se cuentan y no pasan por aquí; hoy no debe quedar ninguna
 * (una prueba lo vigila): los valores de prueba salen del patrón de cada parámetro (candidatos fijos
 * y los `x-aleatorio` de su propio manifiesto) y la trampa a la que apuntan lleva todos los puertos
 * `puerto*` que declara el catálogo.
 */
/* Community no lleva los módulos de pago: allí el catálogo es corto y el mínimo no aplica. */
const MINIMO = existsSync(join(import.meta.dirname, '../../../modulos/ficheros')) ? 100 : -1;
const hay = (orden: string) => spawnSync('sh', ['-c', `command -v ${orden}`]).status === 0;
const pwsh = ['pwsh', 'pwsh-preview'].find(hay);

const contexto: ContextoManual = {
	trampa: { id: 'cebo-1', nombre: 'Cebo' },
	destino: { id: 'srv-1', nombre: 'srv-1', direccion: '10.20.0.9' },
	/* Los puertos del cebo al que apuntan los objetivos se rellenan con los del catálogo (puertosDelCatalogo). */
	trampas: { 'cowrie-1': { direccion: '10.20.0.5', parametros: { puertoSsh: 2222 } } },
	baliza_url: 'https://balizas.ejemplo.local/b/abcdef',
	generado: '2026-12-05T10:00:00.000Z'
};

/*
 * Un valor para un parámetro sin default, que cumpla lo que pide su esquema (patrón, enum, tipo).
 * Sin librería de expresiones inversas: se prueba una lista de valores razonables y se queda con el
 * primero que el patrón acepta. Si ninguno vale, undefined (la vía no se genera y se cuenta).
 */
const CANDIDATOS = [
	'cebo-uno',
	'Cebo_1',
	'cebo1',
	'cebo.docx',
	'Cebo1.docx',
	'svc_cebo1',
	'C:\\Datos\\Cebo',
	'C:\\Datos\\Cebo\\cebo.txt',
	'/srv/cebo',
	'/srv/cebo/cebo.txt',
	'/srv/cebo/',
	'https://contoso.sharepoint.com/sites/F/Shared Documents/Payroll',
	'https://ejemplo.local/',
	'https://ejemplo.local/x',
	'ejemplo.local',
	'admin@ejemplo.local',
	'DOMINIO\\cebo',
	'cebo-rg',
	'Cebo Uno',
	'ClaveDePrueba1',
	'10.0.0.0/24',
	'cebo',
	'a.local,b.local',
	'C:\\Datos\\Cebo\\Claves_1.kdbx',
	'urn:Gastos Concur'
];

/* Los valores que el propio manifiesto propone para el campo (x-aleatorio: base + cifras del sufijo). */
function propuestos(esquema: any): string[] {
	const a = esquema['x-aleatorio'];
	if (!a || !Array.isArray(a.bases)) return [];
	return a.bases.flatMap((b: unknown) => {
		const base = String(b);
		return [base, base + '1'.repeat(Math.max(1, Number(a.sufijo) || 1))];
	});
}
/* Los patrones del catálogo son de JSON Schema (con \p{L}…): se prueban con la bandera u si la admiten. */
function patron(p: string): RegExp {
	try {
		return new RegExp(p, 'u');
	} catch {
		return new RegExp(p);
	}
}
function valorPara(esquema: any): unknown {
	if (esquema.enum) return esquema.enum[0];
	if (esquema['x-trampa']) return 'cowrie-1';
	if (esquema.type === 'boolean') return false;
	if (esquema.type === 'integer' || esquema.type === 'number') return esquema.minimum ?? 1;
	if (esquema.type === 'array') {
		const v = valorPara(esquema.items ?? { type: 'string' });
		return v === undefined ? undefined : [v];
	}
	if (esquema.type !== 'string') return undefined;
	const re = esquema.pattern ? patron(esquema.pattern) : null;
	return [...propuestos(esquema), ...CANDIDATOS].find(
		(c) =>
			(!re || re.test(c)) &&
			c.length >= (esquema.minLength ?? 0) &&
			c.length <= (esquema.maxLength ?? Infinity)
	);
}
function parametrosDe(esquema: any): Record<string, unknown> {
	const dados: Record<string, unknown> = {};
	for (const k of esquema.required ?? []) {
		const prop = esquema.properties?.[k] ?? {};
		if (prop.default !== undefined) continue;
		const v = valorPara(prop);
		if (v !== undefined) dados[k] = v;
	}
	/* Un opcional sin valor por defecto que los pasos usan (la consola lo manda vacío): vacío, si el patrón lo admite. */
	for (const [k, prop] of Object.entries<any>(esquema.properties ?? {})) {
		if (dados[k] !== undefined || prop.default !== undefined || prop.type !== 'string') continue;
		if (!prop.pattern || patron(prop.pattern).test('')) dados[k] = '';
		else {
			const v = valorPara(prop);
			if (v !== undefined) dados[k] = v;
		}
	}
	return dados;
}

/* Todas las honeycosas de modulos/ (trampa.yaml), con la carpeta que las contiene. */
function manifiestos(dir: URL): URL[] {
	const fuera: URL[] = [];
	for (const e of readdirSync(dir, { withFileTypes: true })) {
		const u = new URL(`${e.name}${e.isDirectory() ? '/' : ''}`, dir);
		if (e.isDirectory()) fuera.push(...manifiestos(u));
		else if (e.name === 'trampa.yaml') fuera.push(u);
	}
	return fuera;
}

function generados() {
	const salida: { nombre: string; texto: Uint8Array }[] = [];
	const sinGenerar: string[] = [];
	const ficheros = manifiestos(new URL('../../../modulos/', import.meta.url));
	/* Los puertos de cualquier trampa del catálogo (y la semilla y la clave de siembra que leen de ella): el cebo al que apuntan los objetivos los tiene todos. */
	const puertos: Record<string, number> = { puertoSsh: 2222 };
	for (const f of ficheros) {
		const v = validarHoneycosa(parse(readFileSync(f, 'utf8')));
		if (!v.ok) continue;
		for (const k of Object.keys((v.valor.parametros as any)?.properties ?? {}))
			if (
				(/^puerto[A-Z]/.test(k) || k === 'puerto' || k === 'semilla' || k === 'claveSiembra') &&
				!(k in puertos)
			)
				puertos[k] = 20000 + Object.keys(puertos).length;
	}
	contexto.trampas['cowrie-1'].parametros = puertos;
	for (const f of ficheros) {
		const v = validarHoneycosa(parse(readFileSync(f, 'utf8')));
		if (!v.ok) continue;
		const h = v.valor;
		for (const via of h.vias) {
			if (via.ejecutor !== 'manual@1') continue;
			const p = validarParametros(h.parametros, parametrosDe(h.parametros));
			if (!p.ok) {
				sinGenerar.push(`${h.id}/${via.id}: ${p.errores.join('; ')}`);
				continue;
			}
			const r = renderizar(h, via.id, p.valor, contexto);
			if (!r.ok) {
				sinGenerar.push(`${h.id}/${via.id}: ${r.errores.join('; ')}`);
				continue;
			}
			const pasos: PasosGenerados = r.valor;
			if (pasos.lenguaje !== 'powershell') continue;
			const secretos = Object.fromEntries(
				(pasos.secretos ?? []).map((k) => [k, 'valor-de-prueba'])
			);
			for (const parte of ['colocar', 'retirar', 'probar'] as const) {
				if (parte === 'retirar' && !pasos.retirada.length) continue;
				if (parte === 'probar' && !pasos.prueba) continue;
				const e = exportar(pasos, 'ps1', { parte, nonce: 'abcd1234', secretos });
				salida.push({ nombre: `${h.id}-${via.id}-${parte}.ps1`, texto: e.contenido });
			}
		}
	}
	return { salida, sinGenerar };
}

describe('el catálogo de PowerShell', () => {
	it('genera todas las vías manual@1 con valores de prueba (ninguna se queda fuera)', () => {
		const { sinGenerar, salida } = generados();
		expect(sinGenerar).toEqual([]);
		expect(salida.length).toBeGreaterThan(MINIMO);
	});
});

describe('el analizador de PowerShell y el catálogo', () => {
	if (!pwsh) {
		it.skip('pwsh no está en el PATH: se salta el análisis de los .ps1 del catálogo', () => {});
		return;
	}
	/* Community no lleva los módulos de pago (modulos/ficheros, modulos/nube…): sin catálogo no hay .ps1 que analizar. */
	if (!existsSync(new URL('../../../modulos/ficheros/', import.meta.url))) {
		it.skip('el catálogo de pago no está en este árbol (Community): sin .ps1 que analizar', () => {});
		return;
	}
	it(
		'acepta todos los .ps1 que el catálogo genera con sus valores por defecto',
		{ timeout: 300_000 },
		() => {
			const { salida } = generados();
			expect(salida.length).toBeGreaterThan(MINIMO);
			const dir = mkdtempSync(join(tmpdir(), 'sd-ps1-'));
			try {
				const rutas = salida.map((f, i) => {
					const ruta = join(
						dir,
						`${String(i).padStart(3, '0')}-${f.nombre.replace(/[^A-Za-z0-9._-]/g, '_')}`
					);
					writeFileSync(ruta, f.texto);
					return ruta;
				});
				const script = `Get-ChildItem ${literalPowershell(dir)} -Filter *.ps1 | ForEach-Object { $t = $null; $e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$e); $e | ForEach-Object { $f + ': ' + $_.Message } }`;
				const a = spawnSync(
					pwsh,
					['-NoProfile', '-NonInteractive', '-Command', script.replace('$f +', '$_.Extent.File +')],
					{
						encoding: 'utf8',
						timeout: 280_000
					}
				);
				expect(a.stderr).toBe('');
				expect(a.stdout).toBe('');
				expect(a.status).toBe(0);
				expect(rutas.length).toBe(salida.length);
			} finally {
				rmSync(dir, { recursive: true, force: true });
			}
		}
	);
});

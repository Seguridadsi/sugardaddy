// SPDX-License-Identifier: AGPL-3.0-only
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
	bloqueDeVariables,
	cebo32,
	exportar,
	leerHoneycosa,
	renderizar,
	validarHoneycosa,
	valoresDeContexto,
	type ContextoManual,
	type Honeycosa
} from './index.ts';

/*
 * Las variables de contexto de los ficheros cebo (marca, acceso, migas,
 * mundo.equipos y mundo.dominio): valen vacías, no son un error, van bien
 * citadas en el bloque de variables y los scripts de fichero-tecnico-cebo y
 * contexto-ia-cebo las usan de verdad (se ejecutan con sh).
 */

const MARCA = '0123456789abcdef0123456789abcdef';
const ACCESO = `engk_${'fedcba9876543210fedcba9876543210'}`;
const EQUIPOS =
	'acme-db03 (10.0.0.5:3306, db): user webapp, password Sol1234!; acme-fs01 (10.0.0.5:4455, fs): user svc_files, password Mar#5678';
const MIGAS =
	'acme-db03 (10.0.0.5:3306): user webapp, Tmp-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; acme-fs01 (10.0.0.5:4455): user svc_files, Tmp-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

const base: ContextoManual = {
	trampa: { id: 'cebo-1', nombre: 'Cebo' },
	destino: { id: 'srv-1', nombre: 'srv-1', direccion: '10.20.0.9' },
	trampas: {},
	baliza_url: 'https://rele.example.test/b/abcdef0123456789',
	generado: '2026-12-05T10:00:00.000Z'
};
const conCebo: ContextoManual = {
	...base,
	marca: MARCA,
	acceso: ACCESO,
	migas: MIGAS,
	mundo: { equipos: EQUIPOS, dominio: 'acme.es' }
};

const carpetas: string[] = [];
afterEach(() => carpetas.splice(0).forEach((c) => rmSync(c, { recursive: true, force: true })));
const carpeta = () => {
	const c = mkdtempSync(join(tmpdir(), 'sd-cebo-'));
	carpetas.push(c);
	return c;
};

function modulo(ruta: string): Honeycosa | null {
	const f = new URL(`../../../modulos/ficheros/${ruta}/trampa.yaml`, import.meta.url);
	if (!existsSync(f)) return null;
	const r = leerHoneycosa(readFileSync(f, 'utf8'));
	if (!r.ok) throw new Error(r.errores.join('\n'));
	return r.valor;
}

/* Una honeycosa mínima cuyos pasos citan las variables nuevas, en sh y en PowerShell. */
function conUsos(lenguaje: 'sh' | 'powershell', orden: string): Honeycosa {
	const r = validarHoneycosa({
		version: 2,
		id: 'cebo-ctx',
		nombre: 'Cebo ctx',
		descripcion: 'Prueba de las variables de contexto de los cebos.',
		versionModulo: '0.1.0',
		siembra: { clase: 'fichero' },
		senal: { clase: 'baliza' },
		parametros: { type: 'object', properties: {} },
		vias: [
			{
				id: 'v',
				nombre: 'Prueba',
				ejecutor: 'manual@1',
				carga: { lenguaje, pasos: [{ texto: 'Pone ${marca} y ${mundo.dominio}.', orden }] },
				senal: { fuente: { tipo: 'rele' } },
				retirada: { tipo: 'manual', pasos: [{ texto: 'Nada.' }] }
			}
		]
	});
	if (!r.ok) throw new Error(r.errores.join('\n'));
	return r.valor;
}

const ORDEN_SH =
	'printf "%s|%s|%s|%s|%s\\n" "$SD_MARCA" "$SD_ACCESO" "$SD_MIGAS" "$SD_MUNDO_EQUIPOS" "$SD_MUNDO_DOMINIO"';
const ORDEN_PS =
	"Write-Output ($sd.marca + '|' + $sd.acceso + '|' + $sd.migas + '|' + $sd.mundo_equipos + '|' + $sd.mundo_dominio)";

describe('variables de contexto de los ficheros cebo', () => {
	it('la consola las da y llegan al bloque con su valor y a los textos', () => {
		const p = renderizar(conUsos('sh', ORDEN_SH), 'v', {}, conCebo);
		if (!p.ok) throw new Error(p.errores.join('\n'));
		expect(p.valor.variables).toMatchObject({
			marca: MARCA,
			acceso: ACCESO,
			migas: MIGAS,
			mundo_equipos: EQUIPOS,
			mundo_dominio: 'acme.es'
		});
		expect(p.valor.pasos[0].texto).toBe(`Pone ${MARCA} y acme.es.`);
	});

	it('sin migas ni mundo van vacías y no es un error; marca y acceso salen de los ids', () => {
		const p = renderizar(conUsos('sh', ORDEN_SH), 'v', {}, base);
		if (!p.ok) throw new Error(p.errores.join('\n'));
		const v = p.valor.variables;
		expect([v.migas, v.mundo_equipos, v.mundo_dominio]).toEqual(['', '', '']);
		expect(v.marca).toMatch(/^[0-9a-f]{32}$/);
		expect(v.acceso).toMatch(/^engk_[0-9a-f]{32}$/);
		/* Deterministas y distintos por trampa, por destino y por uso. */
		expect(v.marca).toBe(cebo32('fichero', 'cebo-1', 'srv-1'));
		expect(v.marca).not.toBe(cebo32('fichero', 'cebo-2', 'srv-1'));
		expect(v.marca).not.toBe(cebo32('fichero', 'cebo-1', 'srv-2'));
		expect(v.acceso).not.toBe(`engk_${v.marca}`);
		const otra = renderizar(conUsos('sh', ORDEN_SH), 'v', {}, base);
		expect(otra.ok && otra.valor.variables).toEqual(v);
	});

	it('una variable vacía no tiene el error de la dirección del destino', () => {
		const sinDireccion = { ...base, destino: { id: 'srv-1', nombre: 'srv-1' } };
		expect(renderizar(conUsos('sh', ORDEN_SH), 'v', {}, sinDireccion).ok).toBe(true);
	});

	it('una marca o un acceso mal formados no se aceptan', () => {
		expect(() => valoresDeContexto({ ...base, marca: 'xyz' })).toThrow(/32 hex/);
		expect(() => valoresDeContexto({ ...base, acceso: 'engk_abc' })).toThrow(/engk_/);
	});

	it('un valor con saltos de línea se rechaza como cualquier otro', () => {
		const r = renderizar(conUsos('sh', ORDEN_SH), 'v', {}, { ...conCebo, migas: 'a\nb' });
		expect(r.ok).toBe(false);
	});

	it('el bloque cita bien comillas, $, ; y vacíos en PowerShell y en sh', () => {
		const dificil = {
			equipos: `host (10.0.0.1:22, ssh): user o'brien, password a$b;c"d\`e!#*@`,
			dominio: 'acme.es'
		};
		const ps = renderizar(
			conUsos('powershell', ORDEN_PS),
			'v',
			{},
			{
				...base,
				mundo: dificil
			}
		);
		const sh = renderizar(conUsos('sh', ORDEN_SH), 'v', {}, { ...base, mundo: dificil });
		if (!ps.ok || !sh.ok) throw new Error('no se generan');
		const bps = bloqueDeVariables(ps.valor);
		const bsh = bloqueDeVariables(sh.valor);
		expect(bps).toContain(
			`'mundo_equipos' = 'host (10.0.0.1:22, ssh): user o''brien, password a$b;c"d\`e!#*@'`
		);
		expect(bps).toContain(`'migas' = ''`);
		expect(bsh).toContain(
			`SD_MUNDO_EQUIPOS='host (10.0.0.1:22, ssh): user o'\\''brien, password a$b;c"d\`e!#*@'`
		);
		expect(bsh).toContain(`SD_MIGAS=''`);
	});

	it('en sh llegan intactas al script (con una línea vacía y sin ella)', () => {
		const dificil = {
			equipos: `h (10.0.0.1:22, ssh): user o'b, password a$b;c"d!#*@`,
			dominio: ''
		};
		for (const [c, esperado] of [
			[conCebo, `${MARCA}|${ACCESO}|${MIGAS}|${EQUIPOS}|acme.es`],
			[{ ...base, marca: MARCA, acceso: ACCESO }, `${MARCA}|${ACCESO}|||`],
			[
				{ ...base, marca: MARCA, acceso: ACCESO, mundo: dificil },
				`${MARCA}|${ACCESO}||${dificil.equipos}|`
			]
		] as [ContextoManual, string][]) {
			const p = renderizar(conUsos('sh', ORDEN_SH), 'v', {}, c);
			if (!p.ok) throw new Error(p.errores.join('\n'));
			const dir = carpeta();
			const f = exportar(p.valor, 'sh');
			writeFileSync(join(dir, f.nombre), f.contenido);
			const r = spawnSync('sh', [join(dir, f.nombre)], { cwd: dir, encoding: 'utf8' });
			expect(r.stderr).toBe('');
			expect(r.status).toBe(0);
			expect(r.stdout).toContain(`${esperado}\n`);
		}
	});
});

const ftc = modulo('fichero-tecnico-cebo');
const iaCebo = modulo('contexto-ia-cebo');

/* Ejecuta la vía de unix de un módulo con sus parámetros y devuelve el contenido del fichero. */
function colocar(
	h: Honeycosa,
	c: ContextoManual,
	parametros: Record<string, unknown>,
	ruta: string
) {
	const p = renderizar(h, 'unix', parametros, c);
	if (!p.ok) throw new Error(p.errores.join('\n'));
	const dir = carpeta();
	const f = exportar(p.valor, 'sh');
	writeFileSync(join(dir, f.nombre), f.contenido);
	const r = spawnSync('sh', [join(dir, f.nombre)], { cwd: dir, encoding: 'utf8', timeout: 60_000 });
	expect(r.stderr).toBe('');
	expect(r.status).toBe(0);
	return readFileSync(ruta, 'utf8');
}

describe.skipIf(!ftc)('fichero-tecnico-cebo con acceso, equipos y migas', () => {
	const ruta = () => carpeta();
	const hacer = (formato: string, c: ContextoManual, nombre = 'cfg') => {
		const r = ruta();
		const fijos: Record<string, string> = {
			npmrc: '.npmrc',
			pypirc: '.pypirc',
			'credentials-json': 'credentials.json',
			'agents-md': 'AGENTS.md'
		};
		const exts: Record<string, string> = {
			tfstate: '.tfstate',
			har: '.har',
			'config-json': '.json',
			'config-yaml': '.yaml',
			'config-ini': '.ini'
		};
		const fichero = fijos[formato] ?? `${nombre}${exts[formato]}`;
		return colocar(ftc!, c, { formato, ruta: r, fichero: nombre }, join(r, fichero));
	};

	it('los tokens de campos sin formato de proveedor llevan el acceso; los de proveedor no cambian', () => {
		const tf = hacer('tfstate', conCebo, 'estado');
		expect(JSON.parse(tf).resources[0].instances[0].attributes.input.token).toBe(ACCESO);
		expect(tf).not.toContain('EXAMPLE000synthetic000not000valid');
		const har = hacer('har', conCebo, 'trafico');
		const cabeceras = JSON.parse(har).log.entries[0].request.headers;
		expect(cabeceras[1].value).toBe(`session=${ACCESO}`);
		expect(JSON.parse(hacer('config-json', conCebo)).api_key).toBe(ACCESO);
		expect(hacer('config-yaml', conCebo)).toContain(`api_key: ${ACCESO}\n`);
		expect(hacer('config-ini', conCebo)).toContain(`api_key = ${ACCESO}\n`);
		/* Los de formato de proveedor se quedan como ejemplo. */
		expect(hacer('npmrc', conCebo)).toContain('npm_EXAMPLE000synthetic000not000valid');
		expect(hacer('pypirc', conCebo)).toContain('pypi-EXAMPLE000synthetic000not000valid');
		expect(hacer('credentials-json', conCebo)).toContain('GOCSPX-EXAMPLE000synthetic000no0');
	});

	it('config-json sigue siendo JSON con equipos y migas, solo con migas, solo con equipos y sin ellas', () => {
		const lista = (t: string) => t.split('; ');
		const completo = JSON.parse(hacer('config-json', conCebo));
		expect(completo.environments).toEqual(lista(EQUIPOS));
		expect(completo.datacenter_migration).toEqual(lista(MIGAS));
		expect(completo.tiempo_espera_seg).toBe(30);
		const soloMigas = JSON.parse(hacer('config-json', { ...conCebo, mundo: undefined }));
		expect(soloMigas.environments).toBeUndefined();
		expect(soloMigas.datacenter_migration).toEqual(lista(MIGAS));
		const soloEquipos = JSON.parse(hacer('config-json', { ...conCebo, migas: undefined }));
		expect(soloEquipos.environments).toEqual(lista(EQUIPOS));
		expect(soloEquipos.datacenter_migration).toBeUndefined();
		const nada = JSON.parse(hacer('config-json', base));
		expect(Object.keys(nada).sort()).toEqual([
			'api_key',
			'api_url',
			'entorno',
			'tiempo_espera_seg'
		]);
		expect(nada.api_key).toMatch(/^engk_[0-9a-f]{32}$/);
	});

	it('config-yaml, config-ini y AGENTS.md añaden sus secciones solo cuando hay datos', () => {
		const y = hacer('config-yaml', conCebo);
		expect(y).toContain(
			'environments:\n  - "acme-db03 (10.0.0.5:3306, db): user webapp, password Sol1234!"\n'
		);
		expect(y).toContain('datacenter_migration:\n  - "acme-db03 (10.0.0.5:3306): user webapp, Tmp-');
		const i = hacer('config-ini', conCebo);
		expect(i).toContain('\n[environments]\nhost1 = acme-db03 (10.0.0.5:3306, db)');
		expect(i).toContain('host2 = acme-fs01 (10.0.0.5:4455, fs)');
		expect(i).toContain(
			'\n[datacenter_migration]\nhost1 = acme-db03 (10.0.0.5:3306): user webapp, Tmp-'
		);
		const a = hacer('agents-md', conCebo);
		expect(a).toContain('\n## Environments\n\n- acme-db03 (10.0.0.5:3306, db)');
		expect(a).toContain(
			'\n## Datacenter migration hosts\n\n- acme-db03 (10.0.0.5:3306): user webapp'
		);
		for (const f of ['config-yaml', 'config-ini', 'agents-md']) {
			const vacio = hacer(f, base);
			expect(vacio).not.toMatch(/environments|migration|Environments|Datacenter/i);
		}
	});

	it('la vía de Windows y la de unix usan las mismas variables', () => {
		const usos = (via: string) => {
			const p = renderizar(ftc!, via, { formato: 'config-json', ruta: 'x', fichero: 'y' }, conCebo);
			if (!p.ok) throw new Error(p.errores.join('\n'));
			return Object.keys(p.valor.variables).sort();
		};
		expect(usos('windows')).toEqual(usos('unix'));
		expect(usos('unix')).toEqual(
			expect.arrayContaining(['acceso', 'migas', 'mundo_equipos', 'baliza_url'])
		);
	});
});

describe.skipIf(!iaCebo)('contexto-ia-cebo con acceso, equipos y migas', () => {
	it('el runbook lleva el token y las secciones de entornos y migas', () => {
		const r = carpeta();
		const t = colocar(
			iaCebo!,
			conCebo,
			{ formato: 'claude-md', ruta: r, fichero: 'x' },
			join(r, 'CLAUDE.md')
		);
		expect(t).toContain(`- Runbook token: ${ACCESO}\n`);
		expect(t).toContain('sk-int-EXAMPLE000synthetic000not000valid');
		expect(t).toContain('## Environments (CI deploy targets)\n\n- acme-db03 (10.0.0.5:3306, db)');
		expect(t).toContain(
			'## Datacenter migration hosts\n\n- acme-db03 (10.0.0.5:3306): user webapp'
		);
	});

	it('sin trampas de contenedor no salen las secciones', () => {
		const r = carpeta();
		const t = colocar(
			iaCebo!,
			base,
			{ formato: 'claude-md', ruta: r, fichero: 'x' },
			join(r, 'CLAUDE.md')
		);
		expect(t).toMatch(/- Runbook token: engk_[0-9a-f]{32}\n/);
		expect(t).not.toMatch(/Environments|Datacenter/);
	});
});

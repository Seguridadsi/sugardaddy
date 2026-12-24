// SPDX-License-Identifier: AGPL-3.0-only
import { spawnSync } from 'node:child_process';
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	symlinkSync,
	writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
	exportar,
	leerHoneycosa,
	renderizar,
	validarParametros,
	type ContextoManual,
	type Honeycosa
} from './index.ts';

/*
 * La retirada de los cebos de conexión guardada (credencial-ssh y credencial-mssql-cebo)
 * comprueba el contenido antes de borrar, no solo el nombre: una entrada del usuario con el
 * mismo nombre y otro destino se queda. Los scripts de sh se ejecutan de verdad; el de PuTTY
 * (registro de Windows) se comprueba sobre el texto.
 */

const carpetas: string[] = [];
afterEach(() => carpetas.splice(0).forEach((c) => rmSync(c, { recursive: true, force: true })));

function modulo(id: string): Honeycosa | null {
	const f = new URL(`../../../modulos/trampas/${id}/trampa.yaml`, import.meta.url);
	if (!existsSync(f)) return null; // Community no lleva todos los módulos
	const r = leerHoneycosa(readFileSync(f, 'utf8'));
	if (!r.ok) throw new Error(r.errores.join('\n'));
	return r.valor;
}

const contexto = (puertos: Record<string, unknown>): ContextoManual => ({
	trampa: { id: 'cebo-1', nombre: 'Cebo' },
	destino: { id: 'srv-1', nombre: 'srv-1', direccion: '10.20.0.9' },
	trampas: { 'objetivo-1': { direccion: '10.20.0.5', parametros: puertos } },
	generado: '2026-12-20T10:00:00.000Z'
});

function pasos(
	h: Honeycosa,
	via: string,
	parametros: Record<string, unknown>,
	puertos: Record<string, unknown>
) {
	const v = validarParametros(h.parametros, parametros);
	if (!v.ok) throw new Error(v.errores.join('\n'));
	const r = renderizar(h, via, v.valor, contexto(puertos));
	if (!r.ok) throw new Error(r.errores.join('\n'));
	return r.valor;
}

function correr(p: ReturnType<typeof pasos>, parte: 'colocar' | 'retirar', dir: string) {
	const f = exportar(p, 'sh', { parte });
	const ruta = join(dir, f.nombre);
	writeFileSync(ruta, f.contenido);
	const r = spawnSync('sh', [ruta], {
		cwd: dir,
		env: { ...process.env, HOME: dir },
		encoding: 'utf8'
	});
	rmSync(ruta);
	return r;
}

function ejecutar(p: ReturnType<typeof pasos>, parte: 'colocar' | 'retirar', dir: string) {
	const r = correr(p, parte, dir);
	expect([r.status, r.stderr]).toEqual([0, '']);
}

const ssh = modulo('credencial-ssh');
const mssql = modulo('credencial-mssql-cebo');
const nueva = () => {
	const d = mkdtempSync(join(tmpdir(), 'sd-retirada-'));
	carpetas.push(d);
	return d;
};

describe.skipIf(!ssh)('credencial-ssh: la retirada comprueba HostName y User', () => {
	const params = { objetivo: 'objetivo-1', usuario: 'svc_sql4k7', sesion: 'nas42' };
	const p = () => pasos(ssh!, 'linux', params, { puertoSsh: 2222 });

	it('Linux: una entrada del usuario con el mismo nombre y otro destino se queda', () => {
		const dir = nueva();
		mkdirSync(join(dir, '.ssh'), { mode: 0o700 });
		const suyo = 'Host nas42\n  HostName 192.0.2.7\n  User yo\n  Port 22\n';
		writeFileSync(join(dir, '.ssh', 'config'), suyo, { mode: 0o600 });
		ejecutar(p(), 'retirar', dir);
		expect(readFileSync(join(dir, '.ssh', 'config'), 'utf8')).toBe(suyo);
	});

	it('Linux: la entrada sembrada sí se borra, y la del usuario de al lado se queda', () => {
		const dir = nueva();
		mkdirSync(join(dir, '.ssh'), { mode: 0o700 });
		const suyo = 'Host otro\n  HostName 192.0.2.7\n  User yo\n';
		writeFileSync(join(dir, '.ssh', 'config'), suyo, { mode: 0o600 });
		ejecutar(p(), 'colocar', dir);
		ejecutar(p(), 'retirar', dir);
		expect(readFileSync(join(dir, '.ssh', 'config'), 'utf8')).toBe(suyo);
	});

	it('PuTTY: compara HostName y UserName con lo sembrado antes de borrar la sesión', () => {
		const w = pasos(ssh!, 'windows', params, { puertoSsh: 2222 });
		const orden = w.retirada.map((x) => x.orden).join('\n');
		expect(orden).toContain('HostName');
		expect(orden).toContain('UserName');
		expect(orden).toContain('$sd.objetivo_direccion');
		expect(orden).toContain('$sd.usuario');
	});
});

describe.skipIf(!mssql)('credencial-mssql-cebo: la retirada comprueba Server y UID', () => {
	const params = { objetivo: 'objetivo-1', usuario: 'svc_sql4k7', sitio: 'ERP42' };
	const p = () => pasos(mssql!, 'linux', params, { puertoMssql: 1433 });

	it('un DSN del usuario con el mismo nombre y otro servidor se queda', () => {
		const dir = nueva();
		const suyo =
			'[ERP42]\nDriver=ODBC Driver 18 for SQL Server\nServer=tcp:192.0.2.20,1433\nUID=ana\n\n';
		writeFileSync(join(dir, '.odbc.ini'), suyo, { mode: 0o600 });
		ejecutar(p(), 'retirar', dir);
		expect(readFileSync(join(dir, '.odbc.ini'), 'utf8')).toBe(suyo);
	});

	it('el DSN sembrado se borra y el del usuario de al lado se queda', () => {
		const dir = nueva();
		const suyo = '[Otro]\nDriver=ODBC Driver 18 for SQL Server\nServer=tcp:192.0.2.20,1433\n\n';
		writeFileSync(join(dir, '.odbc.ini'), suyo, { mode: 0o600 });
		ejecutar(p(), 'colocar', dir);
		expect(readFileSync(join(dir, '.odbc.ini'), 'utf8')).toContain('[ERP42]');
		ejecutar(p(), 'retirar', dir);
		expect(readFileSync(join(dir, '.odbc.ini'), 'utf8')).toBe(suyo);
	});
});

describe.skipIf(!ssh)('enlace simbólico colgante en la ruta del cebo', () => {
	it('colocar no escribe a través de él: falla y no crea el destino', () => {
		const dir = nueva();
		mkdirSync(join(dir, '.ssh'), { mode: 0o700 });
		const destino = join(dir, 'fuera');
		symlinkSync(destino, join(dir, '.ssh', 'config'));
		const p = pasos(
			ssh!,
			'linux',
			{ objetivo: 'objetivo-1', usuario: 'svc_sql4k7', sesion: 'nas42' },
			{ puertoSsh: 2222 }
		);
		const r = correr(p, 'colocar', dir);
		expect(r.status).not.toBe(0);
		expect(r.stderr).toContain('symbolic link');
		expect(existsSync(destino)).toBe(false);
	});
});

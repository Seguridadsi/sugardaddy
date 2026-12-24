// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Los guiones de instalación que reescriben el .env (el proxy, el aislamiento, la política de
 * cambios) lo copian entero a un «.env.tmp» antes de moverlo: con el umask de quien instala
 * (022 en el sensor remoto, a partir del paso que copia el .env) ese temporal existía un
 * instante con 0644 y todos sus secretos legibles, y el chmod 600 llegaba tarde. Aquí, con
 * umask 022 y un chmod que anota el modo que tenía el temporal justo antes, se comprueba que
 * nace con 0600. Igual el fichero de proxy de apt, que lleva la contraseña del proxy.
 */
import { spawnSync } from 'node:child_process';
import {
	chmodSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { AISLAMIENTO_SH } from './aislamiento-sh';
import { POLITICA_SH } from './politica-sh';
import { PROXY_SH } from './proxy-sh';

const carpetas: string[] = [];
afterEach(() => carpetas.splice(0).forEach((c) => rmSync(c, { recursive: true, force: true })));

/* Corre el guion con umask 022 y un chmod que apunta «modo ruta» antes de aplicarlo. */
function correr(cuerpo: string) {
	const d = mkdtempSync(join(tmpdir(), 'sd-umask-'));
	carpetas.push(d);
	const bin = join(d, 'bin');
	mkdirSync(bin);
	const anotar = join(d, 'modos');
	writeFileSync(
		join(bin, 'chmod'),
		`#!/bin/bash\nfor f in "\${@:2}"; do [ -e "$f" ] && echo "$(python3 -c 'import os,sys;print(oct(os.stat(sys.argv[1]).st_mode&0o777)[2:])' "$f") $f" >> '${anotar}'; done\nexec /bin/chmod "$@"\n`
	);
	chmodSync(join(bin, 'chmod'), 0o755);
	writeFileSync(join(d, '.env'), 'SECRETO=muy-secreto\nNODO_ID=n\n');
	const r = spawnSync('/bin/bash', ['-c', `set -Eeuo pipefail\numask 022\n${cuerpo}`], {
		env: { PATH: `${bin}:${process.env.PATH ?? '/usr/bin:/bin'}`, DIR: d },
		encoding: 'utf8'
	});
	let modos: string[] = [];
	try {
		modos = readFileSync(anotar, 'utf8').trim().split('\n');
	} catch {
		/* ninguno */
	}
	return { r, d, modos };
}

/* Los modos anotados del temporal, antes de su chmod: todos 600. */
const temporales = (modos: string[]) => modos.filter((m) => m.endsWith('.env.tmp'));

describe('el .env reescrito no pasa por 0644', () => {
	it('sd_proxy_env', () => {
		const { r, d, modos } = correr(
			`${PROXY_SH}\nSD_PROXY=http://u:p@proxy:3128 SD_NO_PROXY=a SD_PROXY_CLIENTE="" SD_PROXY_CA=""\nsd_proxy_env "$DIR/.env"`
		);
		expect(r.status, r.stderr).toBe(0);
		const t = temporales(modos);
		expect(t.length).toBeGreaterThan(0);
		for (const m of t) expect(m.startsWith('600 ')).toBe(true);
		expect(readFileSync(join(d, '.env'), 'utf8')).toContain('SECRETO=muy-secreto');
		expect(statSync(join(d, '.env')).mode & 0o777).toBe(0o600);
	});

	it('sd_aislar_env', () => {
		const { r, d, modos } = correr(
			`${AISLAMIENTO_SH}\nsd_aislar_env "$DIR/.env" TRAMPAS_APPARMOR x`
		);
		expect(r.status, r.stderr).toBe(0);
		const t = temporales(modos);
		expect(t.length).toBe(1);
		expect(t[0].startsWith('600 ')).toBe(true);
		expect(readFileSync(join(d, '.env'), 'utf8')).toContain('TRAMPAS_APPARMOR=x');
		expect(statSync(join(d, '.env')).mode & 0o777).toBe(0o600);
	});

	it('sd_politica_env', () => {
		const { r, d, modos } = correr(
			`${POLITICA_SH}\nACTUALIZACION_POLITICA=auto sd_politica_env "$DIR/.env"`
		);
		expect(r.status, r.stderr).toBe(0);
		const t = temporales(modos);
		expect(t.length).toBe(1);
		expect(t[0].startsWith('600 ')).toBe(true);
		expect(readFileSync(join(d, '.env'), 'utf8')).toContain('SECRETO=muy-secreto');
	});

	it('el fichero de proxy de apt nace con 0600', () => {
		/* Sin /etc de verdad: la ruta de apt se redirige a una carpeta de pruebas. */
		const { r, modos, d } = correr(
			`${PROXY_SH.replaceAll('/etc/apt/apt.conf.d', '"$DIR"/apt')}\nmkdir "$DIR/apt"\nSD_PROXY=http://u:p@proxy:3128 SD_PROXY_CA=""\nsd_proxy_sistema "$DIR"`
		);
		expect(r.status, r.stderr).toBe(0);
		const m = modos.filter((x) => x.endsWith('95sugardaddy-proxy'));
		expect(m.length).toBe(1);
		expect(m[0].startsWith('600 ')).toBe(true);
		expect(statSync(join(d, 'apt', '95sugardaddy-proxy')).mode & 0o777).toBe(0o600);
	});
});

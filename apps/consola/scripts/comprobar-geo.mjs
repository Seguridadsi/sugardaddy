// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Comprueba las bases de DB-IP antes de que entren en la imagen (SC-04, auditoría
 * del 2026-11-24). DB-IP no publica sumas de sus ficheros gratuitos, así que no se
 * puede comprobar que el fichero es el suyo; sí que es lo que dice ser: una base
 * MaxMind de DB-IP, del tipo esperado, construida hace poco, y que da lo conocido
 * para unas IP fijas. Una descarga cortada, cambiada por otra cosa o de hace años
 * para la construcción. Las huellas sha256 quedan en HUELLAS, dentro de la imagen,
 * para poder decir después qué base llevaba cada versión.
 *
 *   node comprobar-geo.mjs <carpeta>
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Reader } from 'maxmind';

const DIAS = 120;

/*
 * IP de redes que no cambian de país ni de dueño (registros regionales, RedIRIS,
 * Google, Cloudflare). Se tolera un fallo, por si DB-IP corrige una: lo que no es
 * la base falla en todas.
 */
const PAISES = [
	['8.8.8.8', 'US'],
	['130.206.1.1', 'ES'],
	['193.0.6.139', 'NL'],
	['202.12.29.205', 'AU'],
	['2001:67c:2e8::1', 'NL'],
	['2001:720::1', 'ES']
];
const ASNS = [
	['8.8.8.8', 15169],
	['1.1.1.1', 13335],
	['193.0.6.139', 3333]
];

function contrastar(ruta, casos, valor) {
	const fallos = casos.filter(([ip, esperado]) => valor(ip) !== esperado);
	if (fallos.length > 1)
		throw new Error(
			`${ruta}: ${fallos.map(([ip, e]) => `${ip} da ${valor(ip) ?? 'nada'}, no ${e}`).join('; ')}`
		);
}

export function comprobarBase(ruta, tipo, ahora = Date.now()) {
	const r = new Reader(readFileSync(ruta));
	const m = r.metadata;
	if (!/dbip|db-ip/i.test(m.databaseType) || !new RegExp(tipo, 'i').test(m.databaseType))
		throw new Error(`${ruta}: es «${m.databaseType}», no una base de DB-IP de ${tipo}`);
	const edad = (ahora - m.buildEpoch.getTime()) / 86_400_000;
	if (edad > DIAS || edad < -2)
		throw new Error(`${ruta}: construida el ${m.buildEpoch.toISOString()}, fuera de plazo`);
	if (tipo === 'country') contrastar(ruta, PAISES, (ip) => r.get(ip)?.country?.iso_code);
	else contrastar(ruta, ASNS, (ip) => r.get(ip)?.autonomous_system_number);
}

export function comprobarCarpeta(dir, ahora = Date.now()) {
	const huellas = [];
	for (const [f, tipo] of [
		['dbip-country-lite.mmdb', 'country'],
		['dbip-asn-lite.mmdb', 'asn']
	]) {
		const ruta = join(dir, f);
		if (!existsSync(ruta)) {
			if (tipo === 'country') throw new Error(`falta ${ruta}`);
			continue;
		}
		comprobarBase(ruta, tipo, ahora);
		huellas.push(f);
	}
	const espana = join(dir, 'espana.bin');
	if (existsSync(espana)) {
		if (statSync(espana).size < 100_000) throw new Error(`${espana}: demasiado pequeño`);
		huellas.push('espana.bin');
	}
	const texto = huellas
		.map(
			(f) =>
				`${createHash('sha256')
					.update(readFileSync(join(dir, f)))
					.digest('hex')}  ${f}`
		)
		.join('\n');
	writeFileSync(join(dir, 'HUELLAS'), texto + '\n');
	return texto;
}

if (import.meta.url === `file://${process.argv[1]}`) {
	try {
		console.log(comprobarCarpeta(process.argv[2] ?? '.'));
	} catch (e) {
		console.error(`geo: ${e.message}`);
		process.exit(1);
	}
}

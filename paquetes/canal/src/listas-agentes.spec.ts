// SPDX-License-Identifier: AGPL-3.0-only
import { createPrivateKey, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
	AGENTES_IA,
	construirListasAgentes,
	firmarDelegacion,
	generarClaves,
	huellaListasAgentes,
	leerCsv,
	redPublica,
	masNuevaListasAgentes,
	MAX_BYTES_LISTAS_AGENTES,
	MSP_REGISTRO,
	validarListasAgentes,
	verificarListasAgentes,
	type ListasAgentes
} from './index.ts';

const firmar = (privada: string, texto: string) =>
	sign(
		null,
		Buffer.from(texto),
		createPrivateKey({ key: Buffer.from(privada, 'base64'), format: 'der', type: 'pkcs8' })
	).toString('base64');

const COMMIT = 'cf360e5b2d4ae1584f6af677b3f83a2375dbbb8f';

/* 120 consolas y 12 informes inventados, con lo que la fuente trae de raro. */
function fuente() {
	const consolas = ['address,port,framework,matched_on,page_title,asn,country,last_seen,honeypot'];
	for (let i = 1; i <= 120; i++)
		consolas.push(
			`5.9.${Math.floor(i / 250)}.${i % 250},8787,artex,title,ARTEX,AS1,DE,2026-11-20,`
		);
	consolas.push('5.9.9.1,9119,hermes,title,"Hermes, login",AS1,DE,2026-11-21,yes');
	consolas.push('5.9.9.2,80,artex,title,x,AS398823,US,2026-11-21,');
	consolas.push('5.9.9.3,50080,agent-zero,title,Agent Zero,AS1,GB,2026-11-10,');
	/* Hermes Agent es un agente general expuesto, no un panel de ataque (como Agent Zero). */
	consolas.push('5.9.9.4,9119,hermes,title,Hermes,AS1,DE,2026-11-21,');
	consolas.push('5.9.9.5,9119,hermes-agent,title,Hermes,AS1,DE,2026-11-21,');
	consolas.push('10.0.0.1,80,artex,title,x,AS1,US,2026-11-21,');
	/* La misma IP con dos paneles: el visto más reciente manda. */
	consolas.push('5.9.0.1,9119,hermes,title,x,AS1,DE,2026-11-22,');
	const indicadores = [
		'type,value,confidence,context,actor,source,source_url,reported,review_by,framework'
	];
	for (let i = 1; i <= 12; i++)
		indicadores.push(
			`ipv4,6.6.6.${i},medium,"seen, in ""quotes""",ARTEX operators,CrowdStrike,https://x,2026-10-07,2027-04-05,artex pentagi`
		);
	indicadores.push('ipv4,5.9.9.1,high,ctx,x,y,https://x,2026-10-07,2027-04-05,artex');
	indicadores.push('ipv4,6.6.7.1,high,ctx,x,y,https://x,2026-10-07,,artex');
	indicadores.push('user_agent,artex/1.0,high,ctx,x,y,https://x,2026-10-07,,artex');
	/* Redes: una /24 pública entra; una /8, una privada y una sin alinear, no o alineada. */
	indicadores.push(
		'ipv4,92.255.57.0/24,medium,ctx,ARTEX operators,Talos,https://x,2026-11-13,2027-05-12,artex'
	);
	indicadores.push('ipv4,6.0.0.0/8,medium,ctx,x,y,https://x,2026-11-13,2027-05-12,artex');
	indicadores.push('ipv4,10.1.0.0/16,medium,ctx,x,y,https://x,2026-11-13,2027-05-12,artex');
	indicadores.push('ipv4,93.1.2.3/24,medium,ctx,x,y,https://x,2026-11-13,2027-05-12,artex');
	indicadores.push('ipv4,6.6.8.1/32,medium,ctx,x,y,https://x,2026-11-13,2027-05-12,artex');
	return {
		consolas: consolas.join('\n') + '\n',
		indicadores: indicadores.join('\r\n'),
		licencia: 'MIT License\n\nCopyright (c) 2026 ThreatDefence Pty Ltd\n',
		commit: COMMIT,
		fecha: '2026-11-23T09:02:16Z'
	};
}

const conEmitida = (l: ListasAgentes, emitida = '2026-11-24T10:00:00Z') =>
	JSON.stringify({ ...l, emitida });

describe('listas de ThreatDefence: construir', () => {
	it('lee el CSV con comillas, comas y saltos de línea de Windows', () => {
		expect(leerCsv('a,b\n"1,2","di ""hola"""\r\n3,\n')).toEqual([
			{ a: '1,2', b: 'di "hola"' },
			{ a: '3', b: '' }
		]);
	});

	it('pone nombre a los frameworks que trae la fuente desde 6bb1bad, y valen al leerlas', () => {
		const f = fuente();
		const nuevos: [string, string][] = [
			['autocve', 'AutoCVE'],
			['vulnerator-ai', 'Vulnerator AI'],
			['cyberstrike', 'CyberStrike'],
			['decepticon', 'Decepticon'],
			['aida', 'AIDA'],
			['bugtraceai', 'BugTraceAI'],
			['chufeng', 'Chufeng Agent Core'],
			['z3r0', 'Z3r0'],
			['airecon', 'AIRecon'],
			['cyber-harness', 'cyber-harness'],
			['luan1aoagent', 'LuaN1aoAgent'],
			['open-kritt', 'open-kritt'],
			['pentest-copilot', 'pentest-copilot'],
			['pentest-harness', 'pentest-harness'],
			['redcell', 'REDCELL'],
			['t3mp3st', 'T3MP3ST'],
			['vigilo', 'Vigilo'],
			['wormxgpt', 'WormXGPT']
		];
		nuevos.forEach(([fw], i) => {
			f.consolas += `5.10.0.${i + 1},8080,${fw},title,x,AS1,DE,2026-11-20,\n`;
		});
		const l = construirListasAgentes(f);
		nuevos.forEach(([, nombre], i) => {
			expect(l.consolas[`5.10.0.${i + 1}`]).toEqual([nombre, 8080, '2026-11-20']);
			expect(AGENTES_IA).toContain(nombre);
		});
		const leidas = validarListasAgentes(JSON.parse(conEmitida(l)));
		expect(leidas.ok).toBe(true);
		if (leidas.ok) expect(Object.keys(leidas.listas.consolas)).toHaveLength(120 + nuevos.length);
	});

	it('pone nombre a los agentes y slugs alternativos, y valen al leerlas', () => {
		const f = fuente();
		const nuevos: [string, string][] = [
			['viper', 'Viper'],
			['deepaudit', 'DeepAudit'],
			['vulnclaw', 'VulnClaw'],
			['strikeagent-atkbrain', 'StrikeAgent AtkBrain-Flash'],
			['muteki', 'Muteki'],
			['sapper-v2', 'sapper-v2'],
			['agenticpentest', 'AgenticPentest'],
			['chufeng-agent-core', 'Chufeng Agent Core']
		];
		nuevos.forEach(([fw], i) => {
			f.consolas += `5.11.0.${i + 1},8787,${fw},title,x,AS1,DE,2026-12-08,\n`;
		});
		const l = construirListasAgentes(f);
		nuevos.forEach(([, nombre], i) => {
			expect(l.consolas[`5.11.0.${i + 1}`]).toEqual([nombre, 8787, '2026-12-08']);
			expect(AGENTES_IA).toContain(nombre);
		});
		const leidas = validarListasAgentes(JSON.parse(conEmitida(l)));
		expect(leidas.ok).toBe(true);
		if (leidas.ok) expect(Object.keys(leidas.listas.consolas)).toHaveLength(120 + nuevos.length);
	});

	it('lleva la confianza y la fecha de revisión de las consolas, sin tocar sus filas', () => {
		const f = fuente();
		f.consolas += '5.8.0.1,9119,artex,basic auth realm (probable),x,AS1,DE,2026-11-21,\n';
		const l = construirListasAgentes(f);
		expect(l.consolasProbables).toEqual(['5.8.0.1']);
		/* 90 días después de la fecha del commit. */
		expect(l.revisarConsolas).toMatch(/^\d{4}-\d{2}-\d{2}$/);
		/* Las filas siguen de tres campos y las de informes de seis: un nodo viejo las descartaría. */
		expect(l.consolas['5.8.0.1']).toHaveLength(3);
		expect(Object.values(l.informes).every((i) => i.length === 6)).toBe(true);
		const leidas = validarListasAgentes(JSON.parse(conEmitida(l)));
		expect(leidas.ok).toBe(true);
		if (leidas.ok) {
			expect(leidas.listas.consolasProbables).toEqual(['5.8.0.1']);
			expect(leidas.listas.revisarConsolas).toBe(l.revisarConsolas);
		}
		/* Lo que no es una IP de las consolas o una fecha, no pasa. */
		const mala = {
			...JSON.parse(conEmitida(l)),
			consolasProbables: ['1.1.1.1', 7],
			revisarConsolas: 'mañana'
		};
		const m = validarListasAgentes(mala);
		expect(m.ok).toBe(true);
		if (m.ok) {
			expect(m.listas.consolasProbables).toEqual([]);
			expect(m.listas.revisarConsolas).toBeUndefined();
		}
	});

	it('quita cebos, la red de cebos, Agent Zero, Hermes y lo privado, y los cebos tampoco van en informes', () => {
		const l = construirListasAgentes(fuente());
		expect(Object.keys(l.consolas)).toHaveLength(120);
		/* Hermes ya no es consola: la IP se queda con el panel de ARTEX. */
		expect(l.consolas['5.9.0.1']).toEqual(['ARTEX', 8787, '2026-11-20']);
		expect(l.consolas['5.9.9.4']).toBeUndefined();
		expect(l.consolas['5.9.9.5']).toBeUndefined();
		expect(l.consolas['5.9.9.1']).toBeUndefined();
		expect(l.consolas['5.9.9.2']).toBeUndefined();
		expect(l.consolas['5.9.9.3']).toBeUndefined();
		expect(l.consolas['10.0.0.1']).toBeUndefined();
		expect(l.honeypots).toEqual(['5.9.9.1', '5.9.9.2']);
		expect(l.informes['5.9.9.1']).toBeUndefined();
		/* Sin fecha de revisión, no entra. */
		expect(l.informes['6.6.7.1']).toBeUndefined();
		expect(l.informes['6.6.6.1']).toEqual([
			['ARTEX', 'PentAGI'],
			'ARTEX operators',
			'CrowdStrike',
			'2026-10-07',
			'2027-04-05',
			'medium'
		]);
		expect(l.licencia).toContain('ThreatDefence');
		expect(l.fuente).toEqual({
			repo: 'ThreatDefence/agentic-attack-detections',
			commit: COMMIT,
			fecha: '2026-11-23T09:02:16Z'
		});
	});

	it('las redes de los informes: públicas, de /16 o más estrechas y escritas igual', () => {
		const l = construirListasAgentes(fuente());
		expect(Object.keys(l.redes)).toEqual(['92.255.57.0/24', '93.1.2.0/24']);
		expect(l.redes['92.255.57.0/24']).toEqual([
			['ARTEX'],
			'ARTEX operators',
			'Talos',
			'2026-11-13',
			'2027-05-12',
			'medium'
		]);
		/* Una /32 es una IP suelta. */
		expect(l.informes['6.6.8.1']).toBeDefined();
		expect(redPublica('2a01:4f8::/32')).toBe('2a01:4f8::/32');
		expect(redPublica('2a01:4f8::/24')).toBeNull();
		expect(redPublica('92.255.57.0')).toBeNull();
	});

	it('una fuente casi vacía es un fichero equivocado', () => {
		expect(() => construirListasAgentes({ ...fuente(), consolas: 'address\n' })).toThrow(
			/too little/
		);
		expect(() => construirListasAgentes({ ...fuente(), commit: 'main' })).toThrow(/40 hex/);
	});
});

describe('listas de ThreatDefence: comprobar', () => {
	const base = construirListasAgentes(fuente());

	it('una fila que no encaja o de un cebo se quita; lo de fuera mal, no vale nada', () => {
		const v = validarListasAgentes({
			...base,
			consolas: {
				...base.consolas,
				'7.7.7.7': ['Un framework inventado', 1, null],
				'192.168.1.1': ['ARTEX', 80, null],
				'7.7.7.8': ['ARTEX', 80, '2026-11-01']
			},
			honeypots: [...base.honeypots, '7.7.7.8']
		});
		expect(v.ok).toBe(true);
		if (!v.ok) return;
		expect(v.listas.consolas['7.7.7.7']).toBeUndefined();
		expect(v.listas.consolas['192.168.1.1']).toBeUndefined();
		expect(v.listas.consolas['7.7.7.8']).toBeUndefined();
		expect(v.descartadas).toBe(3);
		const r = validarListasAgentes({
			...base,
			redes: {
				...base.redes,
				'6.0.0.0/8': base.redes['92.255.57.0/24'],
				'93.1.2.3/24': base.redes['92.255.57.0/24']
			}
		});
		expect(r).toMatchObject({ ok: true, descartadas: 2 });
		/* Una de antes de las redes, sin el campo: vale, sin redes. */
		const { redes: _r, ...sinRedes } = base;
		expect(validarListasAgentes(sinRedes)).toMatchObject({ ok: true, listas: { redes: {} } });
		expect(validarListasAgentes({ ...base, redes: [] })).toMatchObject({ ok: false });
		expect(validarListasAgentes({ ...base, licencia: '' })).toMatchObject({ ok: false });
		expect(validarListasAgentes({ ...base, tipo: 'tor' })).toMatchObject({ ok: false });
		expect(
			validarListasAgentes({ ...base, fuente: { ...base.fuente, repo: 'otro/repo' } })
		).toMatchObject({ ok: false });
	});

	it('demasiadas filas no entran', () => {
		const consolas: Record<string, unknown> = {};
		for (let i = 0; i < 100_001; i++)
			consolas[`8.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`] = ['ARTEX', 80, null];
		expect(validarListasAgentes({ ...base, consolas })).toEqual({
			ok: false,
			motivo: 'the list is too large'
		});
	});

	it('nunca una más vieja ni la misma otra vez', () => {
		const vieja = { fuente: { ...base.fuente, fecha: '2026-11-01T00:00:00Z' } };
		expect(masNuevaListasAgentes(base, vieja)).toBe(true);
		expect(masNuevaListasAgentes(vieja, base)).toBe(false);
		expect(masNuevaListasAgentes(base, base)).toBe(false);
		expect(masNuevaListasAgentes(base, null)).toBe(true);
	});
});

describe('listas de ThreatDefence: firmadas', () => {
	const base = construirListasAgentes(fuente());
	const panel = generarClaves();
	const texto = conEmitida(base);

	it('por el canal: con la clave del panel, sí; con otra o tocada, no', () => {
		const f = { lista: texto, firma: firmar(panel.privada, texto) };
		const v = verificarListasAgentes(f, { panel: [panel.publica] });
		expect(v.ok).toBe(true);
		expect(huellaListasAgentes(texto)).toMatch(/^[0-9a-f]{64}$/);
		const otra = generarClaves();
		expect(
			verificarListasAgentes({ ...f, firma: firmar(otra.privada, texto) }, { panel: panel.publica })
		).toMatchObject({ ok: false, motivo: 'list not signed by Central' });
		expect(
			verificarListasAgentes(
				{ ...f, lista: texto.replace('ARTEX operators', 'ARTEX operatorz') },
				{ panel: panel.publica }
			)
		).toMatchObject({ ok: false });
	});

	it('firmada sin fecha de emisión no vale (solo la de la imagen va sin ella)', () => {
		const t = JSON.stringify(base);
		expect(
			verificarListasAgentes(
				{ lista: t, firma: firmar(panel.privada, t) },
				{ panel: panel.publica }
			)
		).toMatchObject({ ok: false });
	});

	it('la firma del panel no se hace pasar por otro tipo firmado con la misma clave', () => {
		const t = JSON.stringify({ version: 1, tipo: 'tor', ips: [] });
		expect(
			verificarListasAgentes(
				{ lista: t, firma: firmar(panel.privada, t) },
				{ panel: panel.publica }
			)
		).toMatchObject({ ok: false, motivo: 'not an attack-agent list' });
	});

	it('demasiado grande: no se mira ni la firma', () => {
		const t = 'x'.repeat(MAX_BYTES_LISTAS_AGENTES + 1);
		expect(
			verificarListasAgentes(
				{ lista: t, firma: firmar(panel.privada, t) },
				{ panel: panel.publica }
			)
		).toEqual({ ok: false, motivo: 'the list is too large' });
	});

	describe('por el registro de Community', () => {
		const publicacion = generarClaves();
		const registro = generarClaves();
		const cert = (msp: string, caduca = '2027-12-31T00:00:00Z', clave = registro.publica) =>
			firmarDelegacion(publicacion.privada, {
				tipo: 'delegacion-licencias',
				version: 1,
				msp,
				clavePublica: clave,
				modulos: ['dionaea'],
				emitida: '2026-01-01T00:00:00Z',
				caduca
			});
		const ahora = Date.parse('2026-11-24T12:00:00Z');

		it('con el certificado del registro y su clave, sí', () => {
			const f = {
				lista: texto,
				firma: firmar(registro.privada, texto),
				delegacion: cert(MSP_REGISTRO)
			};
			expect(verificarListasAgentes(f, { publicacion: publicacion.publica }, ahora).ok).toBe(true);
		});

		it('firma mala, certificado de un MSP, caducado o de otra clave: no', () => {
			const otra = generarClaves();
			const casos = [
				{ lista: texto, firma: firmar(otra.privada, texto), delegacion: cert(MSP_REGISTRO) },
				{ lista: texto, firma: firmar(registro.privada, texto), delegacion: cert('un-msp') },
				{
					lista: texto,
					firma: firmar(registro.privada, texto),
					delegacion: cert(MSP_REGISTRO, '2026-11-01T00:00:00Z')
				},
				{
					lista: texto,
					firma: firmar(registro.privada, texto),
					delegacion: firmarDelegacion(otra.privada, JSON.parse(cert(MSP_REGISTRO).delegacion))
				},
				/* Sin certificado, una firma suelta no vale para un Community. */
				{ lista: texto, firma: firmar(registro.privada, texto) }
			];
			for (const f of casos)
				expect(verificarListasAgentes(f, { publicacion: publicacion.publica }, ahora).ok).toBe(
					false
				);
		});

		it('una lista con certificado no pasa por el canal', () => {
			const f = {
				lista: texto,
				firma: firmar(panel.privada, texto),
				delegacion: cert(MSP_REGISTRO)
			};
			expect(verificarListasAgentes(f, { panel: panel.publica }).ok).toBe(false);
		});
	});
});

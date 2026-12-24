// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
	bajaCumplida,
	firmarComoPanel,
	firmanteDePrivada,
	generarClaves,
	motivoClavesCommunity,
	textoAvisoBaja,
	verificarAvisoBaja,
	type AvisoBaja
} from './index.ts';

const panel = generarClaves();
const otro = generarClaves();
const AHORA = Date.parse('2026-11-05T10:30:00.000Z');
const ESPERADO = { nodo: 'nodo-1', cliente: 'cliente-1' };

const aviso = (cambios: Partial<AvisoBaja> = {}): AvisoBaja => ({
	tipo: 'baja',
	version: 1,
	nodo: 'nodo-1',
	cliente: 'cliente-1',
	baja: '2026-10-01T09:00:00.000Z',
	emitido: '2026-11-05T10:00:00.000Z',
	...cambios
});
const firmar = async (a: AvisoBaja, con = panel) => {
	const texto = textoAvisoBaja(a);
	return { aviso: texto, ...(await firmarComoPanel(texto, firmanteDePrivada(con.privada))) };
};

describe('aviso de baja (D3-A)', () => {
	it('firmado por el panel, para este nodo y vigente: vale', async () => {
		const r = verificarAvisoBaja(panel.publica, await firmar(aviso()), ESPERADO, AHORA);
		expect(r).toEqual({ ok: true, aviso: aviso() });
	});

	it('con otra clave, o tocado después de firmar, no vale', async () => {
		expect(verificarAvisoBaja(panel.publica, await firmar(aviso(), otro), ESPERADO, AHORA)).toEqual(
			{ ok: false, motivo: 'invalid Central signature' }
		);
		const f = await firmar(aviso());
		const tocado = { ...f, aviso: f.aviso.replace('2026-10-01', '2026-09-01') };
		expect(verificarAvisoBaja(panel.publica, tocado, ESPERADO, AHORA).ok).toBe(false);
	});

	it('un 401, un cuerpo vacío o un estado deseado no son un aviso', async () => {
		for (const x of [null, undefined, {}, { message: 'Revoked node' }, 'Revoked node'])
			expect(verificarAvisoBaja(panel.publica, x, ESPERADO, AHORA).ok).toBe(false);
		/* Otro documento firmado con la misma clave: el tipo no casa. */
		const estado = JSON.stringify({ ...aviso(), tipo: 'estado' });
		const f = {
			aviso: estado,
			...(await firmarComoPanel(estado, firmanteDePrivada(panel.privada)))
		};
		expect(verificarAvisoBaja(panel.publica, f, ESPERADO, AHORA)).toMatchObject({
			ok: false,
			motivo: 'not an offboarding notice'
		});
	});

	it('para otro nodo u otro cliente, no vale', async () => {
		expect(
			verificarAvisoBaja(panel.publica, await firmar(aviso({ nodo: 'nodo-2' })), ESPERADO, AHORA)
		).toMatchObject({ motivo: 'the notice is for another node' });
		expect(
			verificarAvisoBaja(panel.publica, await firmar(aviso({ cliente: 'c-2' })), ESPERADO, AHORA)
		).toMatchObject({ motivo: 'the notice is for another customer' });
	});

	it('uno viejo, o más viejo que el último estado aceptado, no vale', async () => {
		const viejo = await firmar(aviso({ emitido: '2026-11-05T07:00:00.000Z' }));
		expect(verificarAvisoBaja(panel.publica, viejo, ESPERADO, AHORA)).toMatchObject({
			motivo: 'the notice has expired'
		});
		expect(
			verificarAvisoBaja(panel.publica, await firmar(aviso()), ESPERADO, AHORA, {
				ultimoEmitido: '2026-11-05T10:10:00.000Z'
			})
		).toMatchObject({ motivo: 'the notice is older than the last state accepted' });
	});

	it('una fecha de baja posterior a la emisión no vale', async () => {
		expect(
			verificarAvisoBaja(
				panel.publica,
				await firmar(aviso({ baja: '2026-11-06T00:00:00.000Z' })),
				ESPERADO,
				AHORA
			)
		).toMatchObject({ ok: false });
	});

	it('el plazo de 30 días se cuenta con las fechas firmadas', () => {
		expect(bajaCumplida(aviso())).toBe(true);
		expect(bajaCumplida(aviso({ baja: '2026-10-10T09:00:00.000Z' }))).toBe(false);
	});

	it('el vector que comprueba Go (Ed25519 en firma y P-256 en firmas)', () => {
		const v = JSON.parse(readFileSync(new URL('./vectores/baja.json', import.meta.url), 'utf8'));
		const esperado = { nodo: v.aviso.nodo, cliente: v.aviso.cliente };
		const ahora = Date.parse(v.ahora);
		expect(verificarAvisoBaja(v.clavesPanel, v.firmado, esperado, ahora)).toEqual({
			ok: true,
			aviso: v.aviso
		});
		/* Solo con la del HSM (la P-256), por su firma de `firmas`. */
		expect(verificarAvisoBaja([v.clavesPanel[1]], v.firmado, esperado, ahora).ok).toBe(true);
	});
});

describe('claves de Community en una versión de Cloud', () => {
	const k = generarClaves().publica;
	it('solo community y delegaciones, con al menos una community', () => {
		expect(motivoClavesCommunity(`community:${k},delegaciones:${k}`)).toBeNull();
		expect(motivoClavesCommunity(`delegaciones:${k}`)).toMatch(/no community key/);
		expect(motivoClavesCommunity(`cloud:${k},community:${k}`)).toMatch(/only be for/);
		expect(motivoClavesCommunity('')).toMatch(/malformed/);
		expect(motivoClavesCommunity('community:nada')).toMatch(/Community keys/);
	});
});

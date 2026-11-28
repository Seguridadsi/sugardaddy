/*
 * La exportación del inventario de colocaciones (D7): la forma estable, en inglés, que usan el
 * CSV de la consola (routes/decoys/placements/csv) y GET /api/v1/placements y el MCP
 * (api/recursos.ts). Una sola forma: quien pasa de la hoja de cálculo a la API no traduce nada.
 * Aparte, sin base de datos, para probarlo solo; y es de Community (la API no): no importa
 * nada de api/. El escapado del CSV (comillas y anti-fórmula) es el de la descarga de eventos.
 *
 * La ruta y el enlace los pone la consola (quien desplegó, o Graph al subirlo), no el atacante.
 */
import { csvCampo } from './csv-eventos';
import { ABIERTAS, type FilaInventario } from './colocaciones';

const ESTADO_COLOCACION: Record<string, string> = {
	pendiente: 'pending',
	colocada: 'placed',
	retirando: 'removing',
	retirada: 'removed',
	sustituida: 'replaced',
	perdida: 'missing'
};

const RETIRADA_API: Record<string, string> = {
	manual: 'user',
	caducada: 'expired',
	rotada: 'rotated',
	'trampa-retirada': 'decoy_removed',
	'rotacion-cancelada': 'rotation_cancelled'
};

const METODO_COLOCACION: Record<string, string> = {
	'manual@1': 'manual_steps',
	'graph@1': 'microsoft_365',
	'intune@1': 'intune'
};

/* Lo más que se exporta de la historia (retiradas y sustituidas); las abiertas van todas. */
export const MAX_HISTORIA_COLOCACIONES = 500;

export function colocacionApi(c: FilaInventario) {
	return {
		id: c.id,
		/* La trampa ya retirada deja id nulo: el nombre se queda. */
		decoy: { id: c.trampa, name: c.trampaNombre },
		module: c.modulo,
		target: c.destino || c.destinoNombre ? { id: c.destino, name: c.destinoNombre } : null,
		method: METODO_COLOCACION[c.ejecutor] ?? 'other',
		location: c.ubicacion,
		web_url: c.web,
		template_version: c.plantillaVersion,
		sha256: c.sha256,
		status: ESTADO_COLOCACION[c.estado] ?? 'unknown',
		status_reason: c.motivo,
		open: (ABIERTAS as readonly string[]).includes(c.estado),
		placed_at: c.sembrada,
		last_seen_at: c.vista,
		expires_at: c.caduca,
		expired: c.caducada,
		rotation_days: c.rotarDias,
		rotate_at: c.rotarEl,
		rotation_due: c.rotacionVencida,
		replaces: c.sustituye,
		/* Rotación a mano: esta espera a sustituir a otra, o la sustituirá otra que espera. */
		rotation_pending: (c.estado === 'pendiente' && c.sustituye !== null) || c.rotando,
		/* En la que sustituye a otra: hasta cuándo avisa aún el token de aquella. */
		replaced_token_valid_until: c.graciaHasta,
		removed_at: c.retirada,
		removed_by: c.retiradaCodigo ? (RETIRADA_API[c.retiradaCodigo] ?? 'other') : null
	};
}

export const CABECERA_CSV_COLOCACIONES = [
	'placement_id',
	'decoy',
	'decoy_id',
	'module',
	'target',
	'method',
	'location',
	'web_url',
	'template_version',
	'sha256',
	'status',
	'status_reason',
	'placed_at',
	'last_seen_at',
	'expires_at',
	'expired',
	'rotation_days',
	'rotate_at',
	'rotation_due',
	'replaces',
	'removed_at',
	'removed_by'
] as const;

const sino = (b: boolean) => (b ? 'yes' : 'no');

export function construirCsvColocaciones(filas: FilaInventario[]): string {
	const lineas = [CABECERA_CSV_COLOCACIONES.join(',')];
	for (const f of filas) {
		const c = colocacionApi(f);
		lineas.push(
			[
				c.id,
				c.decoy.name,
				c.decoy.id,
				c.module,
				c.target?.name ?? c.target?.id ?? '',
				c.method,
				c.location,
				c.web_url,
				c.template_version,
				c.sha256,
				c.status,
				c.status_reason,
				c.placed_at,
				c.last_seen_at,
				c.expires_at,
				sino(c.expired),
				c.rotation_days,
				c.rotate_at,
				sino(c.rotation_due),
				c.replaces,
				c.removed_at,
				c.removed_by
			]
				.map(csvCampo)
				.join(',')
		);
	}
	/* BOM para que Excel abra el UTF-8 bien; CRLF por costumbre de CSV. */
	return '﻿' + lineas.join('\r\n') + '\r\n';
}

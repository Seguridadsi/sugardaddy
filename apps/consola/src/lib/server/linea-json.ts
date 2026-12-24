// SPDX-License-Identifier: AGPL-3.0-only
import { sql, type AnyColumn, type SQL } from 'drizzle-orm';

/*
 * La línea de un evento leída como jsonb sin que falle nunca por un carácter nulo.
 *
 * La línea se guarda tal como llegó del sensor (su hash cierra la cadena, no se toca),
 * y el atacante puede meter \u0000 en lo que manda: es JSON válido, pero Postgres no lo
 * admite en jsonb («unsupported Unicode escape sequence») y la consulta entera se cae,
 * con la pantalla que la usa (/attack se cayó así en KEBAPS el 2026-12-12). Antes de
 * convertirla se cambia por U+FFFD, como hace sinNulos al guardar usuario y alerta.
 * Un «\\u0000» escrito tal cual dentro de un texto sigue siendo JSON válido tras el cambio.
 */
export const LINEA_SIN_NULOS = (columna: string) =>
	`replace(${columna}, '\\u0000', '\\uFFFD')::jsonb`;

export const lineaJson = (columna: AnyColumn | SQL): SQL =>
	sql`(replace(${columna}, '\\u0000', '\\uFFFD'))::jsonb`;

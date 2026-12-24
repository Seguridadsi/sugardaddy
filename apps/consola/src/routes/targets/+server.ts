// SPDX-License-Identifier: AGPL-3.0-only
import { redirect } from '@sveltejs/kit';

/* Los destinos están ahora en Sensores: con sensor, en su tabla; sin él, en su sección. */
export const GET = ({ url }) => redirect(308, `/sensors${url.search}`);

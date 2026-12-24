<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { verTextoAtacante as ver } from '@sugardaddy/contrato/texto-atacante';
	/*
	 * La infraestructura que el atacante dejó en las trampas: su relé, su proxy,
	 * su webhook, adónde intentó salir, dominios OAST y sus claves (siempre
	 * enmascaradas). Se enseña tal cual; nada de esto se visita ni se usa.
	 */
	import { NOMBRE_CLASE_INFRA, type InfraVista } from '#lib/infraestructura-nombres.ts';
	import { haceCuanto } from '#lib/formato.ts';

	let { filas, ahora }: { filas: InfraVista[]; ahora: number } = $props();
</script>

<section class="panel infra">
	<h2>
		Attacker infrastructure <small>· {filas.length}</small>
	</h2>
	<p class="nota">
		What the attacker typed into the honeypots: its relays, proxies, webhooks, callbacks, where it
		tried to connect out, and its keys (masked). Nothing here is ever contacted or used. Hosts are
		offered as indicators to your responses, always with someone's approval.
	</p>
	<table>
		<thead>
			<tr>
				<th>Type</th>
				<th>Value</th>
				<th>Field</th>
				<th class="num">Events</th>
				<th>Last seen</th>
			</tr>
		</thead>
		<tbody>
			{#each filas as f (`${f.clase}|${f.valor}`)}
				<tr>
					<td>{NOMBRE_CLASE_INFRA[f.clase] ?? f.clase}</td>
					<td class="mono valor">
						{ver(f.valor)}
						{#if f.otrasIps > 0}
							<span
								class="tag"
								title="The same key was seen from other IPs: probably the same operator"
								>also from {f.otrasIps} other {f.otrasIps === 1 ? 'IP' : 'IPs'}</span
							>
						{/if}
					</td>
					<td class="mono campo">{ver(f.campos.join(', '))}</td>
					<td class="num mono">{f.eventos}</td>
					<td>{haceCuanto(f.ultima, ahora)}</td>
				</tr>
			{/each}
		</tbody>
	</table>
</section>

<style>
	.infra {
		margin-bottom: 18px;
		overflow-x: auto;
	}

	h2 {
		font-size: 13px;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--ink-3);
		margin: 0;
		padding: 14px 17px 0;
	}

	h2 small {
		text-transform: none;
		letter-spacing: 0;
		font-weight: 400;
	}

	.nota {
		margin: 0;
		padding: 10px 17px;
		font-size: 12.5px;
		color: var(--ink-2);
	}

	table {
		width: 100%;
		border-collapse: collapse;
		font-size: 13px;
	}

	th,
	td {
		padding: 7px 17px;
		text-align: left;
		border-top: 1px solid var(--line);
		vertical-align: top;
	}

	th {
		font-size: 11px;
		font-weight: 600;
		color: var(--ink-3);
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}

	.num {
		text-align: right;
	}

	.valor,
	.campo {
		overflow-wrap: anywhere;
	}

	.campo {
		color: var(--ink-2);
		font-size: 12px;
	}

	.tag {
		margin-left: 6px;
		padding: 0 5px;
		border-radius: 4px;
		font-family: var(--sans, inherit);
		font-size: 10.5px;
		font-weight: 600;
		color: var(--crit);
		background: color-mix(in oklab, var(--crit) 12%, transparent);
	}
</style>

<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { page } from '$app/state';
	import { pestanaDe } from '#lib/pestanas.ts';
	import { fechaHora } from '#lib/fechas-pantalla.ts';
	import MenuAjustes from '#lib/components/MenuAjustes.svelte';
	import Pestanas from '#lib/components/Pestanas.svelte';

	let { data } = $props();

	/* Descargar (acción) por un lado; qué lleva y qué no (referencia), y las anteriores (datos). */
	const PESTANAS = [
		{ id: 'package', texto: 'Package' },
		{ id: 'contents', texto: 'What it contains' },
		{ id: 'history', texto: 'History' }
	] as const;
	const pestana = $derived(pestanaDe(page.url, PESTANAS));

	const tamano = (b: number | null) =>
		b === null
			? ''
			: b < 1024 * 1024
				? `${Math.max(1, Math.round(b / 1024))} KB`
				: `${(b / 1024 / 1024).toFixed(1)} MB`;

	const INCLUYE = [
		'Node: version, edition, runtime, platform, start time and database version.',
		'Sensors: version, last heartbeat, environment, configuration order state, container engine and the latest machine health (CPU, memory and disk as fractions, output queue, clock skew, job status).',
		'Decoys: module, type, sensor, active or not, placement state and reason, when it was last verified.',
		'Outputs: type, whether active, how many were sent and consecutive failures.',
		'Orders: the last response runs (response, mode, state, reason, time) and the state of sensor configuration orders.',
		'Errors: the latest failures of responses, outputs and sensor configuration, with the text cleaned.',
		'Open health alerts: code and since when.'
	];
	const EXCLUYE = [
		'Events, captured credentials and anything an attacker sent.',
		'IP addresses of any kind, URLs and email addresses (removed from every text).',
		'Secrets, keys, tokens and passwords, and the configuration of outputs and responses.',
		'Decoy parameters, destinations and where things are placed.',
		'Sensor and decoy names, unless you tick «Include sensor and trap names».',
		'Response targets and the events behind a response.'
	];
</script>

<svelte:head>
	<title>Diagnostics — Sugardaddy</title>
</svelte:head>

<div class="cabecera">
	<h1>Settings</h1>
</div>

<MenuAjustes actual="diagnostics" />

<p class="ayuda intro">
	A small file for support: the state of this node, its sensors and decoys, the latest orders and
	errors. It carries no secrets, no events and no IP addresses. It is plain JSON: open it and read
	it before you send it.
</p>

<Pestanas pestanas={PESTANAS} actual={pestana} etiqueta="Diagnostics sections" />

{#if pestana === 'package'}
	<section class="panel bloque">
		<h2>Diagnostic package</h2>
		<p class="ayuda">
			One <code class="mono">.json</code> file, built when you press the button. Every download is recorded
			in the audit log with the file's SHA-256. Only administrators can download it.
		</p>
		<form method="POST" action="/settings/diagnostics/archive">
			<label class="casilla">
				<input type="checkbox" name="names" />
				Include sensor and trap names
			</label>
			<p class="ayuda">
				Off by default: names can say who the customer is or where a sensor is. Support identifies
				them by id.
			</p>
			<button class="boton">Download diagnostic package</button>
		</form>
	</section>
{:else if pestana === 'contents'}
	<section class="panel bloque">
		<h2>Included</h2>
		<ul>
			{#each INCLUYE as t (t)}
				<li>{t}</li>
			{/each}
		</ul>
		<h2 class="segundo">Never included</h2>
		<ul>
			{#each EXCLUYE as t (t)}
				<li>{t}</li>
			{/each}
		</ul>
	</section>
{:else}
	<section class="panel">
		{#if data.historial.length === 0}
			<p class="vacio">No packages downloaded yet.</p>
		{:else}
			<table aria-label="Diagnostic packages downloaded">
				<thead>
					<tr>
						<th>When</th>
						<th>By</th>
						<th>Size</th>
						<th>SHA-256</th>
					</tr>
				</thead>
				<tbody>
					{#each data.historial as h (h.id)}
						<tr>
							<td>{fechaHora(h.cuando)}</td>
							<td>{h.quien}</td>
							<td>{tamano(h.bytes) || '—'}</td>
							<td class="mono hash">{h.sha256 ?? '—'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
	</section>
{/if}

<style>
	.cabecera {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
	}

	.intro {
		max-width: 760px;
	}

	.bloque {
		margin-bottom: 16px;
		padding: 18px 20px 20px;
		max-width: 760px;
	}

	.bloque h2 {
		font-size: 16px;
		font-weight: 600;
	}

	.bloque h2.segundo {
		margin-top: 18px;
	}

	.bloque ul {
		margin: 6px 0 0;
		padding-left: 20px;
		display: grid;
		gap: 4px;
	}

	.vacio {
		padding: 16px 20px;
		margin: 0;
	}

	.casilla {
		display: flex;
		align-items: center;
		gap: 8px;
		margin-bottom: 4px;
	}

	.hash {
		word-break: break-all;
		font-size: 12px;
	}
</style>

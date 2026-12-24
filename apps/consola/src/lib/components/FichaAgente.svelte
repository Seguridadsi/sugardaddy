<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { verTextoAtacante as ver } from '@sugardaddy/contrato/texto-atacante';
	import type { FichaAgente } from '#lib/ficha-agente.ts';

	/* La ficha de caso de un agente de IA (lib/ficha-agente.ts) en el incidente. */
	let {
		ficha,
		retenido = null,
		aprobados = { hay: false, coincide: null }
	}: {
		ficha: FichaAgente;
		retenido?: string | null;
		/* Los agentes de IA aprobados del cliente (lib/agentes-aprobados.ts). */
		aprobados?: { hay: boolean; coincide: string | null };
	} = $props();
</script>

<section class="panel ficha">
	<p class="eyebrow">
		AI agent case card ·
		<span class="certeza certeza-{ficha.certeza}">
			{ficha.certeza === 'confirmed' ? 'Confirmed' : 'Suspected'}
		</span>
	</p>
	<dl>
		<div
			title="Matched against your approved AI agents (Settings → Events), by what the agent said or showed"
		>
			<dt>Your agents</dt>
			<dd>
				{#if aprobados.coincide}
					Approved agent: matches <b>{aprobados.coincide}</b>. Check what it was given to read.
				{:else if aprobados.hay}
					Not one of your approved agents.
				{:else}
					<a href="/settings?tab=events#agentes-aprobados">Declare your approved agents</a> to tell yours
					apart.
				{/if}
			</dd>
		</div>
		{#if ficha.herramienta}
			<div>
				<dt>Tool</dt>
				<dd class="mono">{ver(ficha.herramienta)}</dd>
			</div>
		{/if}
		{#if ficha.modelo}
			<div title="What the agent declared about itself; not verified">
				<dt>Model (declared, unverified)</dt>
				<dd class="mono">{ver(ficha.modelo)}</dd>
			</div>
		{/if}
		{#if ficha.proveedor}
			<div>
				<dt>Provider (declared)</dt>
				<dd class="mono">{ver(ficha.proveedor)}</dd>
			</div>
		{/if}
		{#if ficha.clienteMcp}
			<div>
				<dt>MCP client</dt>
				<dd class="mono">{ver(ficha.clienteMcp)}</dd>
			</div>
		{/if}
		{#if retenido}
			<div>
				<dt>Time held</dt>
				<dd class="mono">{retenido}</dd>
			</div>
		{/if}
		<div title="Events that show this is an AI agent">
			<dt>Evidence</dt>
			<dd class="mono">{ficha.pruebas} {ficha.pruebas === 1 ? 'event' : 'events'}</dd>
		</div>
	</dl>
	{#each [['What it said about itself', ficha.dijo], ['Infrastructure it revealed', ficha.revelo], ['What it took from the decoys', ficha.sellevo]] as [titulo, lista] (titulo)}
		{#if lista.length}
			<p class="sub">{titulo}</p>
			<ul>
				{#each lista as l (l)}<li class="mono">{ver(l)}</li>{/each}
			</ul>
		{/if}
	{/each}
</section>

<style>
	.ficha {
		margin-bottom: 18px;
	}

	dl {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
		gap: 10px 18px;
		margin: 8px 0 0;
	}

	dt {
		font-size: 12px;
		color: var(--ink-2);
	}

	dd {
		margin: 2px 0 0;
		word-break: break-word;
	}

	.sub {
		margin: 14px 0 4px;
		font-size: 12px;
		color: var(--ink-2);
	}

	ul {
		margin: 0;
		padding-left: 18px;
		font-size: 13px;
	}

	li {
		word-break: break-word;
	}

	.certeza {
		font-weight: 700;
	}

	.certeza-confirmed {
		color: var(--sev-alta, #b42318);
	}
</style>

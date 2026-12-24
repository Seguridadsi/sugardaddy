<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import MenuAjustes from '#lib/components/MenuAjustes.svelte';

	let { data } = $props();

	type Fila = (typeof data.lista)[number];
	const cuenta = (e: string) => data.lista.filter((c) => c.estado === e).length;
	const cuando = (c: Fila) =>
		c.dias < 0 ? `expired ${-c.dias} d ago` : c.dias === 0 ? 'expires today' : `${c.dias} d left`;
</script>

<svelte:head>
	<title>Expiries — Sugardaddy</title>
</svelte:head>

<div class="cabecera">
	<h1>Settings</h1>
</div>

<MenuAjustes actual="expiries" />

<p class="ayuda intro">
	Certificates, tokens, licences and secrets of this node that expire, nearest first. Most renew
	themselves; this page shows that they do. Only dates are read here, never a value.
</p>

{#if data.fallos.length}
	<p class="error" role="alert">
		Could not read: {data.fallos.join(', ')}. What is missing from there is not listed below.
	</p>
{/if}

<div class="resumen" aria-label="Summary">
	<span class="chip"><b class="caducado">{cuenta('caducado')}</b> expired</span>
	<span class="chip"><b class="urgente">{cuenta('urgente')}</b> within 7 days</span>
	<span class="chip"><b class="pronto">{cuenta('pronto')}</b> coming up</span>
	<span class="chip"><b class="bien">{cuenta('bien')}</b> OK</span>
</div>

<section class="panel">
	<ul class="lista">
		{#each data.lista as c (c.clave)}
			<li>
				<span class="punto {c.estado}"></span>
				<div class="que">
					<b
						>{#if c.enlace}<a href={c.enlace}>{c.que}</a>{:else}{c.que}{/if}</b
					>
					{#if c.renuevaSola}<small>Renews itself</small>{/if}
					{#if c.estado !== 'bien'}<small class="remedio">{c.remedio}</small>{/if}
				</div>
				<div class="fecha">
					<b class={c.estado}>{cuando(c)}</b>
					<small>{c.caduca.slice(0, 10)}</small>
				</div>
			</li>
		{:else}
			<li>Nothing with an expiry date on this node.</li>
		{/each}
	</ul>
</section>

<style>
	.intro {
		margin: 12px 0;
		max-width: 760px;
	}
	.resumen {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		margin: 0 0 14px;
	}
	.chip {
		border: 1px solid var(--line);
		border-radius: 999px;
		padding: 4px 12px;
		font-size: 13px;
	}
	.caducado,
	.urgente {
		color: var(--crit);
	}
	.pronto {
		color: var(--warn);
	}
	.bien {
		color: var(--ok);
	}
	.panel {
		max-width: 760px;
	}
	.lista {
		list-style: none;
		margin: 0;
		padding: 0 16px;
	}
	.lista li {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		flex-wrap: wrap;
		padding: 12px 0;
		border-bottom: 1px solid var(--line);
	}
	.lista li:last-child {
		border-bottom: none;
	}
	.punto {
		flex: 0 0 10px;
		height: 10px;
		border-radius: 50%;
		margin-top: 6px;
		background: var(--ok);
	}
	.punto.pronto {
		background: var(--warn);
	}
	.punto.urgente,
	.punto.caducado {
		background: var(--crit);
	}
	.que {
		display: flex;
		flex-direction: column;
		gap: 3px;
		min-width: 0;
		flex: 1 1 300px;
		overflow-wrap: anywhere;
	}
	.que small,
	.fecha small {
		color: var(--ink-3);
	}
	.que small.remedio {
		color: inherit;
		font-size: 13px;
	}
	.fecha {
		display: flex;
		flex-direction: column;
		gap: 3px;
		text-align: right;
	}
</style>

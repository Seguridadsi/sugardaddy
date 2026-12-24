<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	/*
	 * Tácticas: lo que han hecho los atacantes contado con MITRE ATT&CK. La matriz dice
	 * cuántos eventos y direcciones hay en cada táctica; al pinchar una, salen sus IP.
	 * El flujo enseña de dónde vienen, qué trampa tocan, qué hacen y en qué táctica cae.
	 */
	import { page } from '$app/state';
	import Pestanas from '#lib/components/Pestanas.svelte';
	import { pestanaDe } from '#lib/pestanas.ts';
	import { nombrePais } from '#lib/formato.ts';
	import Flujo from './Flujo.svelte';

	let { data } = $props();
	const PESTANAS = [
		{ id: 'matrix', texto: 'Matrix' },
		{ id: 'flow', texto: 'Flow' }
	] as const;
	const pestana = $derived(pestanaDe(page.url, PESTANAS));
	const fase = $derived(page.url.searchParams.get('fase'));
	const elegida = $derived(data.matriz.find((c) => c.fase === fase) ?? null);
	const maximo = $derived(Math.max(1, ...data.matriz.map((c) => c.eventos)));
	const cifra = (n: number) => n.toLocaleString('en');
	const enlace = (cambios: Record<string, string | null>) => {
		const p = new URLSearchParams(page.url.search);
		for (const [k, v] of Object.entries(cambios)) {
			if (v === null) p.delete(k);
			else p.set(k, v);
		}
		const q = p.toString();
		return q ? `/attack?${q}` : '/attack';
	};
	const calor = (n: number) =>
		n > 0
			? `color-mix(in srgb, var(--accent) ${Math.round(12 + 88 * (Math.log1p(n) / Math.log1p(maximo)))}%, var(--surface))`
			: 'var(--surface)';
</script>

<svelte:head>
	<title>ATT&CK tactics — Sugardaddy</title>
</svelte:head>

<div class="cabecera">
	<div>
		<h1>ATT&CK tactics</h1>
		<p class="sub">
			What attackers did in your honeypots, mapped to MITRE ATT&CK. Without tests and known
			scanners.
		</p>
	</div>
	<nav class="periodos" aria-label="Period">
		{#each ['24h', '7d', '30d'] as p (p)}
			<a
				href={enlace({ periodo: p === '7d' ? null : p })}
				aria-current={data.periodo === p ? 'page' : undefined}
				>{p === '24h' ? 'Last 24 hours' : `Last ${p.replace('d', '')} days`}</a
			>
		{/each}
	</nav>
</div>

<Pestanas pestanas={PESTANAS} actual={pestana} etiqueta="Tactics views" />

{#if data.total === 0}
	<p class="vacio">No attacks in this period.</p>
{:else if pestana === 'matrix'}
	<section class="panel">
		<ol class="matriz">
			{#each data.matriz as c (c.fase)}
				<li style:background={calor(c.eventos)} class:elegida={c.fase === fase}>
					<a href={enlace({ fase: c.fase === fase ? null : c.fase })} data-sveltekit-noscroll>
						<span class="id mono">{c.tactica}</span>
						<span class="nombre">{c.nombre}</span>
						<span class="n mono">{cifra(c.eventos)}</span>
						<span class="ips">{c.ips === 1 ? '1 IP' : `${cifra(c.ips)} IPs`}</span>
					</a>
				</li>
			{/each}
		</ol>
		<p class="nota">
			{cifra(data.total - data.sinFase)} of {cifra(data.total)} events fall in a tactic; the rest are
			connections and log lines that say nothing on their own. Pick a tactic to see its IPs.
		</p>
	</section>
	{#if elegida}
		<section class="panel">
			<h2>{elegida.nombre} <span class="mono">({elegida.tactica})</span></h2>
			<table>
				<thead>
					<tr
						><th scope="col">Source IP</th><th scope="col">Country</th><th scope="col">Events</th
						></tr
					>
				</thead>
				<tbody>
					{#each data.ipsDe[elegida.fase] ?? [] as x (x.ip)}
						<tr>
							<td class="mono"><a href="/events/ip/{encodeURIComponent(x.ip)}">{x.ip}</a></td>
							<td>{x.pais ? nombrePais(x.pais) : '—'}</td>
							<td class="mono">{cifra(x.eventos)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</section>
	{/if}
{:else}
	<section class="panel">
		<Flujo nodos={data.flujo.nodos} enlaces={data.flujo.enlaces} />
		<p class="nota">The six biggest of each column; the rest is grouped as Other.</p>
	</section>
{/if}
{#if data.recortado}
	<p class="nota">Very busy period: the views use the largest groups of events only.</p>
{/if}

<style>
	.cabecera {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: 16px;
		flex-wrap: wrap;
	}

	.sub,
	.nota,
	.vacio {
		color: var(--ink-2);
	}

	.nota {
		font-size: 12px;
	}

	.periodos {
		display: flex;
		gap: 4px;
	}

	.periodos a {
		padding: 4px 10px;
		border: 1px solid var(--line);
		border-radius: var(--r);
		font-size: 13px;
		text-decoration: none;
		color: var(--ink);
	}

	.periodos a[aria-current='page'] {
		background: var(--ink);
		color: var(--surface);
	}

	.panel {
		margin: 16px 0;
	}

	.matriz {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
		gap: 8px;
	}

	.matriz li {
		border: 1px solid var(--line);
		border-radius: var(--r);
	}

	.matriz li.elegida {
		outline: 2px solid var(--ink);
	}

	.matriz a {
		display: grid;
		gap: 2px;
		padding: 10px;
		color: var(--ink);
		text-decoration: none;
	}

	.id,
	.ips {
		font-size: 11px;
		color: var(--ink-2);
	}

	.nombre {
		font-weight: 600;
		font-size: 13px;
	}

	.n {
		font-size: 20px;
		font-weight: 600;
	}

	table {
		border-collapse: collapse;
		font-size: 13px;
	}

	th,
	td {
		text-align: left;
		padding: 6px 12px 6px 0;
		border-bottom: 1px solid var(--line);
	}
</style>

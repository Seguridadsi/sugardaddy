<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	/*
	 * Unas barras horizontales con su cifra: lo más frecuente arriba. Sin librerías;
	 * cada barra puede llevar un enlace (p. ej., filtrar la lista por ese valor).
	 */
	type Barra = { nombre: string; eventos: number; enlace?: string; titulo?: string };
	let { titulo, barras }: { titulo: string; barras: Barra[] } = $props();
	const maximo = $derived(Math.max(1, ...barras.map((b) => b.eventos)));
	const cifra = (n: number) => n.toLocaleString('en');
</script>

<section class="barras">
	<h3>{titulo}</h3>
	{#if barras.length === 0}
		<p class="vacio">Nothing yet.</p>
	{:else}
		<ol>
			{#each barras as b (b.nombre)}
				<li title={b.titulo ?? b.nombre}>
					<span class="nombre">
						{#if b.enlace}<a href={b.enlace}>{b.nombre}</a>{:else}{b.nombre}{/if}
					</span>
					<span class="pista" aria-hidden="true"
						><span class="barra" style:width="{(100 * b.eventos) / maximo}%"></span></span
					>
					<span class="n mono">{cifra(b.eventos)}</span>
				</li>
			{/each}
		</ol>
	{/if}
</section>

<style>
	h3 {
		font-size: 13px;
		margin: 0 0 6px;
	}

	ol {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: 4px;
	}

	li {
		display: grid;
		grid-template-columns: minmax(0, 9em) 1fr auto;
		gap: 8px;
		align-items: center;
		font-size: 12px;
	}

	.nombre {
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.pista {
		height: 8px;
		background: var(--surface-2);
		border-radius: 4px;
		overflow: hidden;
	}

	.barra {
		display: block;
		height: 100%;
		background: var(--accent);
	}

	.vacio {
		font-size: 12px;
		color: var(--ink-2);
	}
</style>

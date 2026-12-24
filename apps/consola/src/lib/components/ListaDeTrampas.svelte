<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	/*
	 * Las trampas que tocó un incidente. Una IP que barre la red toca decenas: se
	 * ven las primeras y el resto se despliega aquí mismo, sin abrir el incidente.
	 */
	let {
		ids,
		nombres,
		visibles = 3
	}: { ids: string[]; nombres: Record<string, string>; visibles?: number } = $props();
	const nombre = (t: string) => nombres[t] ?? t;
	const resto = $derived(ids.length - visibles);
</script>

{#if resto > 0}
	<details>
		<summary
			>{ids.slice(0, visibles).map(nombre).join(', ')}
			<span class="mas">and {resto} more</span></summary
		>
		<ul>
			{#each ids as t (t)}<li>{nombre(t)}</li>{/each}
		</ul>
	</details>
{:else}
	{ids.map(nombre).join(', ')}
{/if}

<style>
	summary {
		cursor: pointer;
	}

	.mas {
		text-decoration: underline;
		text-decoration-style: dotted;
	}

	ul {
		margin: 4px 0 0;
		padding-left: 18px;
		max-height: 240px;
		overflow: auto;
		font-size: 12.5px;
	}
</style>

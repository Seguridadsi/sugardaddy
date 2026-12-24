<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!--
	Lo que apunta a la trampa que se quería retirar (una credencial cebo que
	lleva a su RDP…): llevarlo a otra del mismo tipo y retirarla de una vez
	(reapuntar.ts). Sale en la lista y en la ficha; las dos mandan a la acción
	de la lista, que es la que lo hace, y la respuesta se ve en la lista.
	Si no hay otra adonde llevarlo, dice qué falta en vez de callar.
-->
<script lang="ts">
	import { enhance } from '$app/forms';
	import { resolve } from '$app/paths';

	type Opcion = { id: string; nombre: string; destino?: string | null; externa?: boolean };
	let {
		mover,
		desdeLista = false
	}: {
		mover: { id: string; dependientes: string[]; opciones: Opcion[] };
		desdeLista?: boolean;
	} = $props();
	const varias = $derived(mover.dependientes.length > 1);
</script>

{#snippet campos()}
	<input type="hidden" name="id" value={mover.id} />
	<label for="mover-a"
		>Point {varias ? 'them' : 'it'} to another honeypot and remove this one:</label
	>
	<select id="mover-a" name="objetivo" required>
		<option value="" selected disabled>Choose a honeypot</option>
		{#each mover.opciones as o (o.id)}
			<option value={o.id}
				>{o.nombre}{o.destino ? ` · on ${o.destino}` : ''}{o.externa
					? ' · faces the internet'
					: ''}</option
			>
		{/each}
	</select>
	<button class="boton peligro">Move and remove</button>
{/snippet}

{#if mover.opciones.length}
	{#if desdeLista}
		<form method="POST" action="?/moverYRetirar" use:enhance class="mover">
			{@render campos()}
		</form>
	{:else}
		<!-- Desde la ficha, sin enhance: la acción es de la lista y se acaba allí, con su mensaje. -->
		<form method="POST" action="{resolve('/decoys')}?/moverYRetirar" class="mover">
			{@render campos()}
		</form>
	{/if}
{:else}
	<p class="ayuda mover">
		There is no other honeypot of the same kind to point {varias ? 'them' : 'it'} to. Deploy one first
		(for example, an RDP honeypot on an internal sensor) and click "Remove" again: you will be able to
		move {varias ? 'them' : 'it'} there and remove this one in one step.
	</p>
{/if}

<style>
	.mover {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
		align-items: center;
		margin: 0 0 1rem;
	}
</style>

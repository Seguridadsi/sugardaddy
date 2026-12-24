<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts" module>
	/*
	 * El resultado de un «Test connection» que no es de una salida: conectores de
	 * respuesta, enriquecimiento, caza en Defender y la credencial de Azure que abre
	 * puertos (lib/server/salidas/prueba-conexion.ts). Qué ha pasado, qué mirar según
	 * la clase del fallo y, si ha ido bien, lo que la credencial puede de más.
	 */
	export type Prueba = { ok: boolean; texto: string; queMirar?: string; avisos?: string[] };
</script>

<script lang="ts">
	let {
		prueba,
		deMas = 'The credential can do more than this needs.'
	}: { prueba: Prueba; deMas?: string } = $props();
</script>

<div
	class="prueba"
	class:bien={prueba.ok && !prueba.avisos?.length}
	class:de-mas={prueba.ok && !!prueba.avisos?.length}
	role="status"
>
	<p>{prueba.texto}</p>
	{#if prueba.queMirar}<p class="mirar">{prueba.queMirar}</p>{/if}
	{#if prueba.ok && prueba.avisos?.length}
		<p class="mirar">
			<strong>{deMas}</strong> If this node is compromised, that is what an attacker could do with it.
			Reduce it:
		</p>
		<ul>
			{#each prueba.avisos as a (a)}<li>{a}</li>{/each}
		</ul>
	{/if}
</div>

<style>
	.prueba {
		margin: 18px 0 0;
		padding: 10px 12px;
		border-radius: var(--r-sm);
		border: 1px solid var(--crit);
		font-size: 13.5px;
	}

	.prueba.bien {
		border-color: var(--ok);
	}

	.prueba.de-mas {
		border-color: var(--warn);
	}

	.prueba ul {
		margin: 6px 0 0;
		padding-left: 18px;
		color: var(--ink-2);
	}

	.prueba p {
		margin: 0;
	}

	.prueba .mirar {
		margin-top: 6px;
		color: var(--ink-2);
	}
</style>

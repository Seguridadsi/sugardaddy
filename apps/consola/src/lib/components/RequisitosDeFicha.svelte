<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { resolve } from '$app/paths';

	/*
	 * Lo que una trampa necesita y conviene saber antes de elegir dónde ponerla
	 * (lib/server/ficha-requisitos.ts): el modo «IP propia», que una máquina
	 * virtual de nube no da, y la trampa a la que apunta un cebo sembrado.
	 */
	type Requisitos = {
		ipPropia: boolean;
		necesita: {
			parametro: string;
			titulo: string;
			obligatorio: boolean;
			modulos: { id: string; nombre: string; puestas: number }[];
		}[];
	};
	let { requisitos, opera = true }: { requisitos: Requisitos; opera?: boolean } = $props();
</script>

{#if requisitos.ipPropia}
	<div class="aviso" role="note">
		<p class="titulo">Needs its own IP address</p>
		<p>
			This honeypot works at the network layer: it takes its own IP on the network it watches, from
			a range reserved when the sensor is installed. That needs a sensor with wired or VLAN
			networking. A virtual machine in the cloud (Azure, AWS, Google Cloud) or a Wi-Fi connection
			cannot give it one, so on those targets it is not offered.
		</p>
		<p>
			To watch a cloud network, use the service honeypots (SSH, web, databases) instead: they record
			whoever probes the ports they publish.
		</p>
	</div>
{/if}

{#each requisitos.necesita as n (n.parametro)}
	{@const hay = n.modulos.reduce((t, m) => t + m.puestas, 0)}
	<div class="aviso" class:falta={n.obligatorio && hay === 0} role="note">
		<p class="titulo">
			{n.obligatorio ? 'Needs' : 'Can point to'} a honeypot you already have
		</p>
		<p>
			This decoy is seeded so that it leads to another honeypot ({n.titulo}). It needs one of:
			{#each n.modulos as m, i (m.id)}
				{#if i > 0}{i === n.modulos.length - 1 ? ' or ' : ', '}{/if}<b>{m.nombre}</b>
			{/each}.
			{#if hay === 0}
				You have none deployed yet, so it cannot be set up. Deploy
				{#each n.modulos as m, i (m.id)}
					{#if i > 0}{' or '}{/if}{#if opera}<a
							href={resolve('/decoys/new/[modulo]', { modulo: m.id })}>{m.nombre}</a
						>{:else}{m.nombre}{/if}
				{/each}
				first.
			{:else}
				You have {hay} deployed: you will choose which one in the form.
			{/if}
		</p>
	</div>
{/each}

<style>
	.aviso {
		margin: 8px 0 12px;
		padding: 10px 14px;
		border-radius: var(--r-sm);
		background: color-mix(in oklab, var(--warn) 10%, var(--surface));
		font-size: 13px;
		color: var(--ink-2);
	}

	.aviso.falta {
		background: color-mix(in oklab, var(--crit) 8%, var(--surface));
	}

	.aviso p {
		margin: 3px 0;
	}

	.titulo {
		font-weight: 600;
		color: var(--ink-1, inherit);
	}
</style>

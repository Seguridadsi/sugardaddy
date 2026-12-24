<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!--
	La película del ataque de una dirección (lib/pelicula.ts): el resumen en llano,
	hasta qué fase de ATT&CK llegó y la línea de tiempo por escenas.
-->
<script lang="ts">
	import { verTextoAtacante as ver } from '@sugardaddy/contrato/texto-atacante';
	import { horaLarga } from '#lib/fechas-pantalla.ts';
	import { FASES, type Pelicula } from '#lib/pelicula.ts';

	let {
		pelicula,
		nombres,
		total,
		tope
	}: {
		pelicula: Pelicula;
		nombres: Record<string, string>;
		total: number;
		tope: number;
	} = $props();

	const alcanzadas = $derived(new Set(pelicula.alcanzadas));
	const nombreTrampa = (id: string) => nombres[id] ?? id;
	const duracion = (desde: string, hasta: string) => {
		const s = Math.round((Date.parse(hasta) - Date.parse(desde)) / 1000);
		if (s < 60) return `${s} s`;
		if (s < 3600) return `${Math.round(s / 60)} min`;
		return `${(s / 3600).toFixed(1)} h`;
	};
</script>

{#if !pelicula.escenas.length}
	<p class="vacio">There is nothing to tell yet: only connections or log notices.</p>
{:else}
	<section class="panel pel resumen">
		<h2>What happened</h2>
		<ul>
			{#each pelicula.resumen as frase, i (i)}
				<li class:primera={i === 0}>{frase}</li>
			{/each}
		</ul>
		{#if total > tope}
			<p class="nota">
				Built from the latest {tope.toLocaleString('en-GB')} of {total.toLocaleString('en-GB')} events.
			</p>
		{/if}
	</section>

	<section class="panel pel">
		<h2>How far it got <small>MITRE ATT&amp;CK tactics</small></h2>
		<ol class="fases">
			{#each FASES as f (f.id)}
				<li class:si={alcanzadas.has(f.id)} class:final={pelicula.hastaDonde?.id === f.id}>
					<span class="nombre">{f.nombre}</span>
					<span class="tactica mono">{f.tactica}</span>
				</li>
			{/each}
		</ol>
	</section>

	<section class="panel pel">
		<h2>Timeline</h2>
		<ol class="escenas">
			{#each pelicula.escenas as e, i (i)}
				<li class="escena fase-{e.fase.id}">
					<div class="cuando mono">
						{horaLarga(e.desde)}{#if e.hasta !== e.desde}<span class="dura">
								· {duracion(e.desde, e.hasta)}</span
							>{/if}
					</div>
					<div class="que">
						<span class="etiqueta">{e.fase.nombre}</span>
						<span class="n"
							>{e.n}
							{e.n === 1 ? 'event' : 'events'} · {e.trampas.map(nombreTrampa).join(', ')}</span
						>
						{#if e.ejemplos.length}
							<ul class="ejemplos">
								{#each e.ejemplos as x, j (j)}<li class="mono">{ver(x)}</li>{/each}
							</ul>
						{/if}
					</div>
				</li>
			{/each}
		</ol>
	</section>
{/if}

<style>
	/* El borde y el fondo de .panel son globales; el margen y el título, de cada página. */
	.pel {
		padding: 0 17px 14px;
		margin-bottom: 16px;
	}
	.pel h2 {
		font-size: 13px;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--ink-3);
		margin: 0 0 10px;
		padding: 14px 0 0;
	}
	.pel h2 small {
		text-transform: none;
		letter-spacing: 0;
	}
	.vacio {
		color: var(--ink-2);
	}
	.resumen ul {
		margin: 0;
		padding-left: 18px;
	}
	.resumen li {
		margin: 4px 0;
	}
	.resumen li.primera {
		font-weight: 600;
		list-style: none;
		margin-left: -18px;
	}
	.nota {
		color: var(--ink-2);
		font-size: 12.5px;
		margin: 8px 0 0;
	}
	h2 small {
		font-weight: 400;
		color: var(--ink-2);
		font-size: 12px;
		margin-left: 6px;
	}
	.fases {
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.fases li {
		display: flex;
		flex-direction: column;
		padding: 6px 9px;
		border: 1px solid var(--line);
		border-radius: var(--r-sm);
		color: var(--ink-2);
		background: var(--surface);
		font-size: 12.5px;
		min-width: 0;
	}
	.fases li.si {
		color: var(--ink);
		border-color: color-mix(in srgb, var(--accent) 55%, var(--line));
		background: color-mix(in srgb, var(--accent) 14%, var(--surface));
	}
	.fases li.final {
		border-color: var(--crit);
		background: color-mix(in srgb, var(--crit) 14%, var(--surface));
	}
	.fases .tactica {
		font-size: 11px;
		color: var(--ink-2);
	}
	.escenas {
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.escena {
		display: grid;
		grid-template-columns: minmax(150px, 210px) 1fr;
		gap: 12px;
		padding: 10px 0 10px 12px;
		border-left: 3px solid var(--line);
		border-bottom: 1px solid var(--line);
	}
	.escena.fase-acceso,
	.escena.fase-escalada,
	.escena.fase-lateral {
		border-left-color: var(--warn);
	}
	.escena.fase-exfiltracion,
	.escena.fase-impacto,
	.escena.fase-control {
		border-left-color: var(--crit);
	}
	.cuando {
		font-size: 12.5px;
		color: var(--ink-2);
	}
	.etiqueta {
		font-weight: 600;
		margin-right: 8px;
	}
	.n {
		color: var(--ink-2);
		font-size: 12.5px;
	}
	.ejemplos {
		margin: 4px 0 0;
		padding-left: 16px;
		font-size: 12.5px;
		overflow-wrap: anywhere;
	}
	@media (max-width: 640px) {
		.escena {
			grid-template-columns: 1fr;
			gap: 2px;
		}
	}
</style>

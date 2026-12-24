<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	/*
	 * Live: lo que está entrando ahora, sin recargar. Las cifras y el mapa son de la última
	 * hora y se renuevan cada medio minuto; el listado crece arriba con cada evento que llega
	 * por /live/stream. «Pause» congela lo que se ve (lo que llega mientras tanto se guarda
	 * y entra al seguir).
	 */
	import { onMount } from 'svelte';
	import { horaLarga } from '#lib/fechas-pantalla.ts';
	import { nombreAccion, nombrePais, nombreSeveridad } from '#lib/formato.ts';
	import MapaEnDirecto from './MapaEnDirecto.svelte';
	import Barras from '#lib/components/Barras.svelte';
	import { descargarPng } from '#lib/exportar-png.ts';

	let { data } = $props();

	type Evento = (typeof data.eventos)[number];
	const MAXIMO = 200;

	// svelte-ignore state_referenced_locally
	let eventos = $state<Evento[]>(data.eventos);
	// svelte-ignore state_referenced_locally
	let resumen = $state(data.resumen);
	let pulsos = $state<{ id: string; pais: string }[]>([]);
	let enPausa = $state(false);
	let retenidos = $state<Evento[]>([]);
	let estado = $state<'conectando' | 'en directo' | 'sin conexión'>('conectando');
	let nuevos = $state(new Set<string>());
	/* La fila elegida (al pasar por encima o con el teclado): se resalta en el mapa. */
	let elegido = $state<Evento | null>(null);
	let dibujo = $state<SVGSVGElement>();
	let exportando = $state(false);

	async function exportar() {
		if (!dibujo) return;
		exportando = true;
		try {
			await descargarPng(dibujo, `live-map-${new Date().toISOString().slice(0, 16)}.png`);
		} finally {
			exportando = false;
		}
	}

	function entrar(lote: Evento[]) {
		/* Llegan en orden de entrada: el más nuevo, arriba. Al reconectar se repite alguno. */
		const ya = new Set(eventos.map((e) => e.id));
		const arriba = lote.filter((e) => !ya.has(e.id)).reverse();
		if (!arriba.length) return;
		eventos = [...arriba, ...eventos].slice(0, MAXIMO);
		nuevos = new Set(arriba.map((e) => e.id));
		const conPais = arriba.flatMap((e) => (e.pais ? [{ id: e.id, pais: e.pais }] : []));
		pulsos = [...conPais.slice(0, 20), ...pulsos].slice(0, 40);
	}

	function seguir() {
		enPausa = false;
		if (retenidos.length) entrar(retenidos);
		retenidos = [];
	}

	onMount(() => {
		const canal = new EventSource(`/live/stream?desde=${data.desde}`);
		canal.onopen = () => (estado = 'en directo');
		canal.onerror = () =>
			(estado = canal.readyState === EventSource.CLOSED ? 'sin conexión' : 'conectando');
		canal.addEventListener('eventos', (m) => {
			const lote = JSON.parse((m as MessageEvent<string>).data) as Evento[];
			if (enPausa) retenidos = [...retenidos, ...lote].slice(-MAXIMO);
			else entrar(lote);
		});
		canal.addEventListener('resumen', (m) => {
			if (!enPausa) resumen = JSON.parse((m as MessageEvent<string>).data);
		});
		return () => canal.close();
	});

	const cifra = (n: number) => n.toLocaleString('en');
	const ETIQUETA_ESTADO = {
		conectando: 'Connecting…',
		'en directo': 'Live',
		'sin conexión': 'Disconnected: reload the page'
	};
</script>

<svelte:head>
	<title>Live — Sugardaddy</title>
</svelte:head>

<div class="cabecera">
	<div>
		<h1>Live</h1>
		<p class="sub">
			What is hitting your honeypots right now. Figures and map cover the last hour.
		</p>
	</div>
	<div class="acciones">
		<p class="estado" class:vivo={estado === 'en directo' && !enPausa} role="status">
			<span class="luz" aria-hidden="true"></span>
			{enPausa
				? `Paused${retenidos.length ? ` · ${retenidos.length} waiting` : ''}`
				: ETIQUETA_ESTADO[estado]}
		</p>
		<button type="button" class="secundario" onclick={exportar} disabled={exportando}
			>Export map (PNG)</button
		>
		{#if enPausa}
			<button type="button" onclick={seguir}>Follow live</button>
		{:else}
			<button type="button" class="secundario" onclick={() => (enPausa = true)}>Pause</button>
		{/if}
	</div>
</div>

<dl class="cifras">
	<div>
		<dt>Events</dt>
		<dd class="mono">{cifra(resumen.eventos)}</dd>
	</div>
	<div>
		<dt>Source IPs</dt>
		<dd class="mono">{cifra(resumen.ips)}</dd>
	</div>
	<div>
		<dt>Countries</dt>
		<dd class="mono">{cifra(resumen.paises)}</dd>
	</div>
	<div>
		<dt>Honeypots hit</dt>
		<dd class="mono">{cifra(resumen.trampas)}</dd>
	</div>
	<div class:alerta={resumen.criticos > 0}>
		<dt>Critical</dt>
		<dd class="mono">{cifra(resumen.criticos)}</dd>
	</div>
</dl>

<section class="panel">
	<MapaEnDirecto
		origenes={resumen.origenes}
		sensores={resumen.sensores}
		flujos={resumen.flujos}
		{pulsos}
		{elegido}
		bind:svg={dibujo}
	/>
	<p class="atribucion">
		Public IPs only, without tests or known scanners. Geolocation:
		<a href="https://db-ip.com" rel="noreferrer noopener" target="_blank">DB-IP</a> (CC BY 4.0).
	</p>
</section>

<section class="panel barras-hora" aria-label="Last hour breakdown">
	<Barras
		titulo="By source country"
		barras={resumen.origenes.slice(0, 8).map((o) => ({
			nombre: nombrePais(o.pais),
			eventos: o.eventos,
			titulo: `${nombrePais(o.pais)}: ${cifra(o.ips)} IPs`
		}))}
	/>
	<Barras
		titulo="By honeypot"
		barras={resumen.porTrampa.map((t) => ({ nombre: t.nombre, eventos: t.eventos }))}
	/>
	<Barras
		titulo="By event type"
		barras={resumen.porTipo.map((t) => ({
			nombre: nombreAccion[t.nombre] ?? t.nombre,
			eventos: t.eventos
		}))}
	/>
</section>

<section class="panel">
	<h2>Latest events</h2>
	{#if eventos.length === 0}
		<p class="vacio">No events yet. New ones will appear here as they arrive.</p>
	{:else}
		<div class="tabla">
			<table>
				<thead>
					<tr>
						<th scope="col">Time</th>
						<th scope="col">Severity</th>
						<th scope="col">Honeypot</th>
						<th scope="col">Action</th>
						<th scope="col">Source</th>
						<th scope="col">Network</th>
						<th scope="col">Country</th>
						<th scope="col">Sensor</th>
					</tr>
				</thead>
				<tbody>
					{#each eventos as e (e.id)}
						<tr
							class="sev-{e.severidad}"
							class:nuevo={nuevos.has(e.id)}
							class:elegida={elegido?.id === e.id}
							onmouseenter={() => (elegido = e)}
							onmouseleave={() => (elegido = null)}
							onfocusin={() => (elegido = e)}
							onfocusout={() => (elegido = null)}
						>
							<!-- La hora lleva a la lista de eventos de ese origen (con el detalle y la
							     repetición de la sesión); la IP, a su ficha con la película del ataque. -->
							<td class="mono">
								{#if e.ip}<a href="/events?origen={encodeURIComponent(e.ip)}"
										>{horaLarga(e.cuando)}</a
									>{:else}{horaLarga(e.cuando)}{/if}
							</td>
							<td><span class="sev sev-{e.severidad}">{nombreSeveridad(e.severidad)}</span></td>
							<td>{e.trampa}</td>
							<td>
								{nombreAccion[e.accion] ?? e.accion}
								{#if e.prueba}<span class="marca">test</span>{/if}
								{#if e.escaner}<span class="marca">scanner</span>{/if}
							</td>
							<td class="mono">
								{#if e.ip}<a href="/events/ip/{encodeURIComponent(e.ip)}">{e.ip}</a>{:else}—{/if}
							</td>
							<td>
								<span class="mono">{e.red ?? '—'}</span>
								{#if e.organizacion}<span class="org">{e.organizacion}</span>{/if}
							</td>
							<td>{e.pais ? nombrePais(e.pais) : '—'}</td>
							<td>{e.sensor ?? '—'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</section>

<style>
	.cabecera {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: 16px;
		flex-wrap: wrap;
	}

	.sub {
		color: var(--ink-2);
		margin: 4px 0 0;
	}

	.acciones {
		display: flex;
		align-items: center;
		gap: 12px;
	}

	.estado {
		display: flex;
		align-items: center;
		gap: 6px;
		margin: 0;
		font-size: 13px;
		color: var(--ink-2);
	}

	.luz {
		width: 9px;
		height: 9px;
		border-radius: 50%;
		background: var(--ink-3);
	}

	.estado.vivo .luz {
		background: var(--accent);
		box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 30%, transparent);
	}

	.cifras {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
		gap: 12px;
		margin: 16px 0;
	}

	.cifras div {
		border: 1px solid var(--line);
		border-radius: var(--r);
		background: var(--surface);
		padding: 10px 12px;
	}

	.cifras dt {
		font-size: 12px;
		color: var(--ink-2);
	}

	.cifras dd {
		margin: 2px 0 0;
		font-size: 24px;
		font-weight: 600;
	}

	.cifras .alerta {
		border-color: var(--s-critica);
		box-shadow: inset 4px 0 0 var(--s-critica);
	}

	.panel {
		margin-bottom: 16px;
	}

	.atribucion,
	.vacio {
		font-size: 12px;
		color: var(--ink-2);
	}

	.tabla {
		overflow-x: auto;
	}

	table {
		width: 100%;
		border-collapse: collapse;
		font-size: 13px;
	}

	th,
	td {
		text-align: left;
		padding: 6px 8px;
		border-bottom: 1px solid var(--line);
		white-space: nowrap;
	}

	th {
		font-weight: 600;
		color: var(--ink-2);
	}

	tr.sev-alta td:first-child,
	tr.sev-critica td:first-child {
		box-shadow: inset 4px 0 0 var(--sev);
	}

	tr.elegida td {
		background: color-mix(in srgb, var(--sev) 10%, transparent);
	}

	.barras-hora {
		padding: 12px;
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
		gap: 16px;
	}

	tr.nuevo {
		animation: entra 2s ease-out;
	}

	@keyframes entra {
		from {
			background: color-mix(in srgb, var(--accent) 25%, transparent);
		}
		to {
			background: transparent;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		tr.nuevo {
			animation: none;
		}
	}

	.org {
		display: block;
		font-size: 11px;
		color: var(--ink-2);
		max-width: 22ch;
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.marca {
		font-size: 11px;
		border: 1px solid var(--line);
		border-radius: 4px;
		padding: 0 4px;
		margin-left: 4px;
		color: var(--ink-2);
	}
</style>

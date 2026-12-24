<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { page } from '$app/state';
	import Pestanas from '#lib/components/Pestanas.svelte';
	import { fechaHora, fechaCorta } from '#lib/fechas-pantalla.ts';
	import { pestanaDe } from '#lib/pestanas.ts';

	let { data } = $props();

	/*
	 * Una pestaña por marco (el reglamento 2024/2690 va con NIS2) y las
	 * obligaciones aparte. Las mismas que PESTANAS_MARCO del servidor.
	 */
	const PESTANAS = [
		{ id: 'ens', texto: 'ENS', marcos: ['ens'] },
		{ id: 'nis2', texto: 'NIS2', marcos: ['nis2', 'reg-2024-2690'] },
		{ id: 'iso27001', texto: 'ISO 27001', marcos: ['iso27001'] },
		{ id: 'dora', texto: 'DORA', marcos: ['dora'] },
		{ id: 'd3fend', texto: 'D3FEND', marcos: ['d3fend'] },
		{ id: 'engage', texto: 'Engage', marcos: ['engage'] },
		{ id: 'obligations', texto: 'Your obligations', marcos: [] as string[] }
	] as const;
	const pestana = $derived(pestanaDe(page.url, PESTANAS));
	const marcosDe = (id: string) =>
		data.marcos.filter((m) =>
			(PESTANAS.find((p) => p.id === id)?.marcos as readonly string[] | undefined)?.includes(
				m.marco
			)
		);

	const NOMBRE_ESTADO: Record<string, string> = {
		apoyada: 'Supported',
		condicional: 'Conditional',
		indirecta: 'Indirect only',
		sin: 'Not covered'
	};
	const NOMBRE_ENCAJE: Record<string, string> = {
		directo: 'Direct',
		parcial: 'Partial',
		indirecto: 'Indirect'
	};
	/* El periodo de la evidencia, conservando la pestaña. */
	const conDias = (n: number) => {
		const p = new URLSearchParams(page.url.search);
		if (n === 90) p.delete('days');
		else p.set('days', String(n));
		const q = p.toString();
		return q ? `?${q}` : page.url.pathname;
	};
	const num = (n: number) => n.toLocaleString('en-GB');
</script>

<svelte:head>
	<title>Compliance — Sugardaddy</title>
</svelte:head>

<div class="cabecera">
	<div>
		<h1>Compliance</h1>
		<p class="ayuda">
			Which ENS, NIS2, ISO 27001, DORA, D3FEND and Engage measures the honeypots running on this
			node help meet, and the evidence they provide, worked out from your own setup.
		</p>
	</div>
	<div class="acciones">
		{#if data.community}
			<p class="ayuda nube">The auditor report (PDF and CSV) comes with Sugardaddy Cloud.</p>
		{:else}
			<a class="boton" href="/compliance/report?days={data.dias}" target="_blank" rel="noopener"
				>Auditor report (PDF)</a
			>
			<a
				class="boton secundario"
				href="/compliance/report/csv?days={data.dias}"
				data-sveltekit-reload>CSV</a
			>
		{/if}
	</div>
</div>

<section class="panel contexto" aria-label="What this is worked out from">
	<ul>
		<li><b>{num(data.trampas)}</b> honeypot{data.trampas === 1 ? '' : 's'} running</li>
		<li>
			SIEM:
			{#if data.siem.length}
				<b>{data.siem.map((s) => s.nombre).join(', ')}</b>
			{:else}
				<b>none</b>{data.community ? ' (Cloud)' : ''}
			{/if}
		</li>
		<li>
			Automatic response:
			{#if data.conRespuesta}
				<b>on for {num(data.conRespuesta)}</b>
			{:else}
				<b>off</b>{data.community ? ' (Cloud)' : ''}
			{/if}
		</li>
		<li>External: <b>{num(data.externas)}</b></li>
		<li class="periodo">
			Evidence since {fechaCorta(data.desde)}:
			{#each data.periodos as n (n)}
				<a href={conDias(n)} aria-current={n === data.dias ? 'true' : undefined}>{n} days</a>
			{/each}
		</li>
	</ul>
</section>

<Pestanas pestanas={PESTANAS} actual={pestana} etiqueta="Frameworks" />

{#if pestana === 'obligations'}
	<section class="panel obligaciones">
		<p class="ayuda">
			A decoy also creates a few duties of its own. These are not support for a measure: they are
			what you need to do so the decoys do not contradict the rest of your controls.
		</p>
		<ol>
			{#each data.obligaciones as o (o.id)}
				<li>
					<h3>{o.titulo}</h3>
					<p class="medidas">{o.medidas.join(' · ')}</p>
					<p>{o.texto}</p>
					<p class="estado">{o.estado}</p>
					{#if o.enlaces.length}
						<p class="enlaces">
							{#each o.enlaces as e (e.href)}
								<a href={e.href} data-sveltekit-reload={e.recargar ? '' : undefined}>{e.texto}</a>
							{/each}
						</p>
					{/if}
					{#if o.id === 'aviso-empleados'}
						<blockquote>{data.avisoEmpleados}</blockquote>
					{/if}
				</li>
			{/each}
		</ol>
	</section>
{:else}
	{#each marcosDe(pestana) as m (m.marco)}
		<section class="panel marco">
			<header>
				<h2>{m.nombre}</h2>
				<p class="resumen">
					<b>{m.apoyadas} of {m.total}</b> measures that decoys can help with are supported by what is
					running now.
				</p>
				{#if data.notas[m.marco]}<p class="ayuda">{data.notas[m.marco]}</p>{/if}
			</header>
			<table>
				<thead>
					<tr>
						<th>Measure</th>
						<th>Status</th>
						<th>What helps meet it</th>
						<th class="num">Evidence</th>
					</tr>
				</thead>
				<tbody>
					{#each m.filas as f (f.clave)}
						<tr>
							<td class="medida">
								<a class="mono codigo" href={f.fuente} target="_blank" rel="noopener noreferrer"
									>{f.codigo}</a
								>
								<span>{f.nombre}</span>
								{#if f.glosa}<small>({f.glosa})</small>{/if}
								{#if f.aplica}<small class="aplica">{f.aplica}</small>{/if}
							</td>
							<td><span class="estado-{f.estado} tag">{NOMBRE_ESTADO[f.estado]}</span></td>
							<td>
								<ul class="partes">
									{#each f.partes as p (p.refuerzo ?? 'base')}
										<li>
											<span class="parte">
												{#if p.refuerzo}
													{p.refuerzo}{p.nombreRefuerzo ? ` · ${p.nombreRefuerzo}` : ''}
													<small
														>{p.desde
															? `required from ${p.desde}`
															: 'not required in any category'}</small
													>
												{:else}
													Base
												{/if}
											</span>
											{#if p.contribuyentes.length}
												<ul class="quien">
													{#each p.contribuyentes as c (c.tipo + c.id)}
														<li>
															<b>{c.nombre}</b>
															{#if c.tipo === 'trampa' && c.nombreModulo !== c.nombre}
																<small>{c.nombreModulo}</small>
															{:else if c.tipo === 'respuesta'}
																<small>automatic response</small>
															{/if}
															<span class="tag">{NOMBRE_ENCAJE[c.encaje]}</span>
															{#if c.condicion}
																<span
																	class="cond cond-{c.condicion.estado}"
																	title={c.condicion.detalle}>{c.condicion.texto}</span
																>
															{/if}
														</li>
													{/each}
												</ul>
											{/if}
											{#if p.pista}<p class="pista">{p.pista}</p>{/if}
										</li>
									{/each}
								</ul>
							</td>
							<td class="num">
								{#if f.estado === 'sin'}
									—
								{:else}
									{num(f.eventos)}<small>events</small>
									{#if f.ultimo}<small>last {fechaHora(f.ultimo)}</small>{/if}
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</section>
	{/each}
	<p class="aviso">{data.aviso}</p>
{/if}

<style>
	.cabecera {
		display: flex;
		align-items: flex-start;
		justify-content: space-between;
		gap: 16px;
		margin-bottom: 18px;
	}

	.acciones {
		display: flex;
		gap: 8px;
		align-items: center;
	}

	.ayuda {
		margin: 6px 0 0;
		max-width: 72ch;
		color: var(--ink-2);
	}

	.nube {
		max-width: 32ch;
		text-align: right;
	}

	.secundario {
		background: var(--surface-2);
		color: var(--ink);
	}

	.contexto {
		padding: 10px 16px;
		margin-bottom: 14px;
	}

	.contexto ul {
		display: flex;
		flex-wrap: wrap;
		gap: 6px 22px;
		margin: 0;
		padding: 0;
		list-style: none;
		color: var(--ink-2);
	}

	.contexto b {
		color: var(--ink);
	}

	.periodo a {
		margin-left: 8px;
		color: var(--accent);
	}

	.periodo a[aria-current] {
		font-weight: 700;
		text-decoration: none;
		color: var(--ink);
	}

	.marco {
		margin-bottom: 18px;
		overflow-x: auto;
	}

	.marco header {
		padding: 16px 18px 6px;
	}

	.marco h2 {
		font-size: 16px;
		font-weight: 600;
		margin: 0;
	}

	.resumen {
		margin: 4px 0 0;
	}

	table {
		width: 100%;
		border-collapse: collapse;
	}

	th,
	td {
		text-align: left;
		vertical-align: top;
		padding: 10px 16px;
		border-bottom: 1px solid var(--line);
	}

	th {
		font-size: 11px;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--ink-3);
	}

	.num {
		text-align: right;
		white-space: nowrap;
	}

	td small {
		display: block;
		color: var(--ink-3);
		font-size: 12px;
	}

	.medida {
		min-width: 220px;
	}

	.codigo {
		display: block;
		font-weight: 600;
		color: var(--accent);
		text-decoration: none;
	}

	.aplica {
		margin-top: 2px;
	}

	.partes,
	.quien {
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.partes > li + li {
		margin-top: 8px;
	}

	.parte {
		font-weight: 600;
		font-size: 13px;
	}

	.parte small {
		display: inline;
		margin-left: 6px;
		font-weight: 400;
	}

	.quien li {
		display: flex;
		flex-wrap: wrap;
		align-items: baseline;
		gap: 4px 8px;
		padding: 2px 0 2px 12px;
	}

	.quien small {
		display: inline;
	}

	.cond {
		font-size: 12px;
	}

	.cond-cumplida {
		color: var(--ok);
	}

	.cond-falta {
		color: var(--warn);
	}

	.cond-del-cliente {
		color: var(--ink-3);
	}

	.pista {
		margin: 2px 0 0 12px;
		font-size: 12.5px;
		color: var(--ink-2);
	}

	.estado-apoyada {
		background: var(--accent-soft);
		color: var(--accent);
	}

	.estado-condicional {
		color: var(--warn);
	}

	.aviso {
		max-width: 80ch;
		color: var(--ink-3);
		font-size: 12.5px;
	}

	.obligaciones {
		padding: 14px 18px;
	}

	.obligaciones ol {
		margin: 12px 0 0;
		padding-left: 20px;
	}

	.obligaciones li + li {
		margin-top: 16px;
	}

	.obligaciones h3 {
		font-size: 14px;
		margin: 0;
	}

	.obligaciones p {
		margin: 4px 0 0;
		max-width: 80ch;
	}

	.medidas {
		font-size: 12px;
		color: var(--ink-3);
	}

	.estado {
		font-weight: 600;
	}

	.enlaces a {
		margin-right: 14px;
		color: var(--accent);
	}

	blockquote {
		margin: 8px 0 0;
		padding: 10px 14px;
		border-left: 3px solid var(--marca);
		background: var(--surface-2);
		max-width: 80ch;
	}

	@media (max-width: 720px) {
		.cabecera {
			flex-direction: column;
		}

		.nube {
			text-align: left;
		}
	}
</style>

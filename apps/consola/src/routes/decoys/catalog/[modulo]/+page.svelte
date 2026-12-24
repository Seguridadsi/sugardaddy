<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import LogoTrampa from '#lib/components/LogoTrampa.svelte';
	import RequisitosDeFicha from '#lib/components/RequisitosDeFicha.svelte';
	import { licenciaVisible, nombreTipo } from '#lib/formato.ts';
	import { iconoTrampa } from '#lib/logos.ts';
	import { puede } from '#lib/permisos.ts';

	let { data } = $props();
	const m = $derived(data.modulo);
	const opera = $derived(puede(page.data.usuario?.roles ?? [], 'desplegar'));
	const administra = $derived(puede(page.data.usuario?.roles ?? [], 'ajustes'));
	/* Si lleva el logotipo de un proyecto, el reconocimiento que pide su licencia. */
	const credito = $derived(iconoTrampa(m.procedencia).credito);
</script>

<svelte:head>
	<title>{m.nombre} — Sugardaddy</title>
</svelte:head>

<a class="volver" href={resolve('/decoys/catalog')}>← Catalog</a>

<div class="cabecera">
	<div class="titulo">
		<LogoTrampa procedencia={m.procedencia} pictograma={m.pictograma} grande />
		<div>
			<p class="eyebrow">{nombreTipo[m.tipo]} · v{m.version}</p>
			<h1>{m.nombre}</h1>
		</div>
	</div>
	<p class="desc">{m.descripcion}</p>
	{#if m.instaladas > 0}
		<p class="estado instalada">
			✓ Deployed{m.instaladas > 1 ? ` · ${m.instaladas}` : ''}
			<a href="/decoys">View in Honeypots</a>
		</p>
	{:else if m.disponible}
		<p class="estado incluida">Available</p>
	{:else}
		<p class="estado no-incluida">{m.porQueNo}</p>
	{/if}
</div>

<div class="rejilla">
	<div class="principal">
		{#if m.ficha}
			<section class="panel bloque">
				<RequisitosDeFicha requisitos={data.requisitos} {opera} />
				<h2>What it detects</h2>
				<p>{m.ficha.detecta}</p>
				<h2>Where to deploy it</h2>
				<p>{m.ficha.donde}</p>
				{#if m.ficha.requisitos.length}
					<h2>What it requires</h2>
					<ul>
						{#each m.ficha.requisitos as r (r)}<li>{r}</li>{/each}
					</ul>
				{/if}
			</section>

			<section class="panel bloque">
				<h2>How to deploy it</h2>
				{#if m.ficha.instalacion.automatica}
					<h3>Automatic</h3>
					<p>
						From this console: you choose the sensor and its settings, and the sensor deploys it on
						its own.
					</p>
					{#if m.disponible && opera && m.desplegable}
						<a class="boton principal" href={resolve('/decoys/new/[modulo]', { modulo: m.id })}
							>Deploy</a
						>
					{/if}
				{/if}
				{#if m.ficha.instalacion.manual?.length}
					<h3>Manual</h3>
					<p>For your administrator to carry out, step by step:</p>
					<ol>
						{#each m.ficha.instalacion.manual as paso, i (i)}<li>{paso}</li>{/each}
					</ol>
					{#if !m.ficha.instalacion.automatica && m.disponible && opera && m.desplegable}
						<p>
							From this console: you choose where, and the console prepares the steps with your
							details, as a script and as a change-management document.
						</p>
						<a class="boton principal" href={resolve('/decoys/new/[modulo]', { modulo: m.id })}
							>Deploy</a
						>
					{/if}
				{/if}
				{#if !m.disponible}
					{#if m.activarConRegistro}
						<p class="nota">
							{m.porQueNo}: {m.registroCaducado ? 'renew it' : 'activate the free honeypots'} in
							{#if administra}<a href="{resolve('/settings')}#free-registration">Settings</a
								>{:else}Settings{/if}
							and you will be able to deploy it, at no cost.
						</p>
					{:else}
						<p class="nota">
							{m.porQueNo}: you can see how it works, but not deploy it. Contact {data.operador} if you
							are interested.
						</p>
					{/if}
				{/if}
			</section>
		{:else}
			<section class="panel bloque">
				<p>{m.descripcion}</p>
				{#if m.disponible && opera && m.desplegable}
					<a class="boton principal" href={resolve('/decoys/new/[modulo]', { modulo: m.id })}
						>Deploy</a
					>
				{/if}
			</section>
		{/if}
	</div>

	<aside class="panel ficha">
		<h2>Status</h2>
		<p class="eyebrow">In your organization</p>
		<ul class="comprobaciones">
			<li class:si={m.incluida}>
				{m.incluida ? 'Included in your plan' : (m.porQueNo ?? 'Not included in your plan')}
			</li>
			{#if m.dePago && m.incluida}
				<li class:si={m.licenciaCubierta}>
					{m.licenciaCubierta ? 'Covered by your license' : (m.porQueNo ?? 'Needs a license')}
				</li>
			{/if}
			<li class:si={m.instaladas > 0}>
				{m.instaladas === 0
					? 'Not deployed'
					: m.instaladas === 1
						? 'One deployed'
						: `${m.instaladas} deployed`}
			</li>
			{#if m.instaladas > 0}
				<li class:si={m.enMarcha === m.instaladas} class:aviso={m.enMarcha < m.instaladas}>
					{m.enMarcha === m.instaladas
						? m.instaladas === 1
							? 'Running'
							: 'All running'
						: `${m.enMarcha} of ${m.instaladas} running`}
				</li>
			{/if}
		</ul>
		<p class="eyebrow">Maturity</p>
		{#if m.madurez}
			<p class="nivel {m.madurez.nivel}">{m.madurez.etiqueta}</p>
			<p class="explicacion">{m.madurez.explicacion}</p>
			<ul class="comprobaciones">
				<li class:si={m.madurez.hecha}>Built</li>
				<li class:si={m.madurez.probada}>
					{#if m.madurez.probada}
						Tested on {m.madurez.probadaEl}
					{:else if m.madurez.publicada && !m.madurez.banco}
						No test bench: checked on real systems only
					{:else}
						Not tested for this version
					{/if}
				</li>
				<li class:si={m.madurez.publicada}>
					{m.madurez.publicada
						? `Released in Sugardaddy ${m.madurez.versionNodo}${m.madurez.versionModulo ? ` (module v${m.madurez.versionModulo})` : ''}`
						: `Not in Sugardaddy ${m.madurez.versionNodo}`}
				</li>
				<li class:si={m.madurez.soportada}>
					{m.madurez.soportada ? 'Supported' : 'Not supported'}
				</li>
			</ul>
		{:else if m.dePartner}
			<p class="explicacion">Its maturity is up to {data.operador}, who develops it.</p>
		{:else}
			<p class="explicacion">
				Unknown: this node does not have the signed release that states it. It is checked again in a
				few minutes.
			</p>
		{/if}

		<h2>Technical details</h2>
		{#if m.ajustes.length}
			<p class="eyebrow">Configurable</p>
			<p>{m.ajustes.join(' · ')}</p>
		{/if}
		{#if m.puertos.length}
			<p class="eyebrow">Default ports</p>
			<p class="mono">{m.puertos.join(', ')}</p>
		{/if}
		{#if m.aislamiento}
			<p class="eyebrow">Isolation</p>
			<p>
				{m.aislamiento.salida ? 'Internet access' : 'No internet access'} ·
				{m.aislamiento.soloLectura ? 'read-only' : 'writable'} ·
				<span class="mono">{m.aislamiento.cpu} CPU, {m.aislamiento.memoriaMb} MB</span>
			</p>
		{/if}
		{#if m.imagen}
			<p class="eyebrow">Image</p>
			<p class="mono imagen">{m.imagen}</p>
		{/if}
		{#if m.dePartner}
			<p class="eyebrow">Signed by</p>
			<p>Developed and signed by {data.operador}. Not reviewed by SeguridadSI.</p>
		{/if}
		{#if m.procedencia}
			<p class="eyebrow">Origin</p>
			<p>
				<a href={m.procedencia.url} rel="noreferrer noopener" target="_blank"
					>{m.procedencia.proyecto}</a
				>
				· {licenciaVisible(m.procedencia.licencia)}{m.dePartner
					? ''
					: ' · reviewed and signed by SeguridadSI'}
			</p>
			{#if credito}
				<p class="credito">{credito}</p>
			{/if}
		{/if}
	</aside>
</div>

<style>
	.volver {
		font-size: 13px;
		font-weight: 600;
		text-decoration: none;
	}

	.cabecera {
		margin: 14px 0 20px;
	}

	.titulo {
		display: flex;
		align-items: center;
		gap: 14px;
	}

	h1 {
		font-size: clamp(24px, 5vw, 32px);
		font-weight: 700;
		margin-top: 3px;
	}

	.desc {
		max-width: 70ch;
		color: var(--ink-2);
		margin: 6px 0 0;
	}

	.estado {
		margin: 10px 0 0;
		font-size: 13px;
		font-weight: 600;
	}

	.incluida {
		color: var(--ok);
	}

	.instalada {
		color: var(--ok);
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}

	.instalada a {
		margin-left: 8px;
		font-weight: 500;
		text-transform: none;
		letter-spacing: 0;
	}

	.no-incluida {
		color: var(--ink-3);
	}

	.rejilla {
		display: grid;
		gap: 16px;
		grid-template-columns: minmax(0, 1fr) 340px;
		align-items: start;
	}

	@media (max-width: 1148px) {
		.rejilla {
			grid-template-columns: minmax(0, 1fr);
		}
	}

	.principal {
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	.bloque,
	.ficha {
		padding: 18px 20px 20px;
	}

	h2 {
		font-size: 15px;
		font-weight: 600;
		margin: 16px 0 4px;
	}

	h2:first-child {
		margin-top: 0;
	}

	h3 {
		font-size: 13.5px;
		font-weight: 600;
		margin: 12px 0 2px;
	}

	.bloque p,
	.bloque li {
		font-size: 14px;
		color: var(--ink-2);
	}

	.bloque .boton {
		margin-top: 8px;
	}

	.nota {
		margin-top: 14px;
		font-size: 13px;
		color: var(--ink-3);
	}

	.ficha .eyebrow {
		margin: 14px 0 4px;
	}

	.ficha p {
		margin: 0;
		font-size: 13px;
	}

	.ficha .credito {
		margin-top: 6px;
		font-size: 12px;
		color: var(--ink-3);
	}

	.ficha h2:not(:first-child) {
		margin-top: 22px;
	}

	.comprobaciones {
		list-style: none;
		margin: 0;
		padding: 0;
		font-size: 13px;
	}

	.comprobaciones li {
		position: relative;
		padding-left: 20px;
		margin: 3px 0;
		color: var(--ink-3);
	}

	.comprobaciones li::before {
		content: '–';
		position: absolute;
		left: 2px;
	}

	.comprobaciones li.si {
		color: var(--ink-1);
	}

	.comprobaciones li.si::before {
		content: '✓';
		color: var(--ok);
	}

	.comprobaciones li.aviso {
		color: var(--warn);
	}

	.nivel {
		font-weight: 700;
	}

	.nivel.soportada {
		color: var(--ok);
	}

	.ficha .explicacion {
		margin: 2px 0 8px;
		font-size: 12.5px;
		color: var(--ink-3);
	}

	.imagen {
		font-size: 11.5px;
		word-break: break-all;
		color: var(--ink-2);
	}
</style>

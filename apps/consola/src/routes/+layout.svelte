<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import '@sugardaddy/estilo/app.css';
	import '@sugardaddy/estilo/senaletica.css';
	import { ICONOS_MENU, type IconoMenu } from '@sugardaddy/estilo/iconos-menu';
	import { asset, resolve } from '$app/paths';
	import { afterNavigate, refreshAll } from '$app/navigation';
	import { page } from '$app/state';
	import { nombreRol, puede } from '#lib/permisos.ts';
	import { onMount } from 'svelte';
	import { vigilarSesion } from '#lib/sesion-caducada.ts';
	import SelectorZona from '#lib/components/SelectorZona.svelte';
	import { anotarZonaDelNavegador, diaHora, fechaHora, fechaLarga } from '#lib/fechas-pantalla.ts';

	let { data, children } = $props();

	/* También en la pantalla de entrada: así lo primero que se ve al entrar ya sale en su zona. */
	onMount(() => {
		if (anotarZonaDelNavegador() && data.usuario) void refreshAll();
	});
	/*
	 * Con sesión de verdad: si caduca, a la entrada sin esperar a que se recargue.
	 * $effect y no onMount: tras entrar, el layout ya estaba montado sin usuario.
	 */
	const conSesion = $derived(!!data.usuario && !data.modoDesarrollo);
	$effect(() => (conSesion ? vigilarSesion() : undefined));

	const esAdmin = $derived(puede(data.usuario?.roles ?? [], 'ajustes'));

	/* El menú agrupa por lo que se va a hacer. Avisos y administración, solo para quien los puede usar. */
	const grupos = $derived(
		[
			{
				titulo: 'Overview',
				entradas: [
					...(data.configuracion.pendiente
						? [{ href: '/setup', texto: 'Setup', icono: 'configuracion' }]
						: []),
					{ href: '/', texto: 'Dashboard', icono: 'resumen' },
					{ href: '/map', texto: 'Deployment map', icono: 'mapa' }
				]
			},
			{
				titulo: 'Detect',
				entradas: [
					{ href: '/live', texto: 'Live', icono: 'directo' },
					{ href: '/events', texto: 'Events', icono: 'eventos' },
					{ href: '/attack', texto: 'ATT&CK tactics', icono: 'tacticas' },
					...(data.validacion
						? [{ href: '/validation', texto: 'Validation', icono: 'validacion' }]
						: []),
					{ href: '/passwords', texto: 'Captured passwords', icono: 'contrasenas' }
				]
			},
			{
				titulo: 'Deploy',
				entradas: [
					{ href: '/decoys', texto: 'Honeypots', icono: 'trampas' },
					{ href: '/decoys/catalog', texto: 'Catalog', icono: 'catalogo' },
					{ href: '/sensors', texto: 'Sensors', icono: 'sensores' },
					{ href: '/maintenance', texto: 'Maintenance', icono: 'mantenimiento' }
				]
			},
			{
				titulo: 'Respond',
				entradas: [
					{ href: '/responses', texto: 'Response', icono: 'respuestas' },
					{ href: '/lists', texto: 'Lists', icono: 'listas' },
					...(esAdmin ? [{ href: '/alerts', texto: 'Alerts & SIEM', icono: 'avisos' }] : [])
				]
			},
			{
				titulo: 'Admin',
				entradas: [
					{ href: '/compliance', texto: 'Compliance', icono: 'cumplimiento' },
					...(esAdmin
						? [
								{ href: '/users', texto: 'Users', icono: 'usuarios' },
								{
									href: '/settings',
									hash: data.community ? '#free-registration' : '#central',
									texto: 'License',
									icono: 'licencia'
								},
								{ href: '/logs', texto: 'Audit logs', icono: 'logs' },
								{ href: '/settings', texto: 'Settings', icono: 'ajustes' }
							]
						: [])
				]
			}
		].filter((g) => g.entradas.length > 0) as {
			titulo: string;
			entradas: { href: string; hash?: string; texto: string; icono: IconoMenu }[];
		}[]
	);

	/* Los destinos (la ficha de cada máquina y los que no tienen sensor) cuelgan de Sensores. */
	const actual = (e: { href: string; hash?: string }) => {
		const ruta = page.url.pathname;
		if (e.hash) return ruta === e.href && page.url.hash === e.hash;
		if (e.href === '/') return ruta === '/';
		if (e.href === '/settings')
			return ruta.startsWith(e.href) && !['#free-registration', '#central'].includes(page.url.hash);
		/* Las trampas puestas (/decoys) y el catálogo (/decoys/catalog) son dos
		   entradas: la de arriba no debe encenderse cuando estás en el catálogo. */
		if (e.href === '/decoys')
			return ruta.startsWith('/decoys') && !ruta.startsWith('/decoys/catalog');
		return ruta.startsWith(e.href) || (e.href === '/sensors' && ruta.startsWith('/targets'));
	};

	/*
	 * Un solo aviso a la vez, el más importante, con los demás detrás. El orden
	 * es de importancia: primero lo que cambia quién está dentro o qué se ve.
	 */
	const avisos = $derived(
		(
			[
				data.usuario?.emergencia && 'emergencia',
				(data.soporte?.estado === 'abierto' ||
					(data.soporte?.estado === 'solicitado' && esAdmin)) &&
					'soporte',
				(data.acceso.estado !== 'restringida' || data.acceso.cortafuegosMal) && 'acceso',
				data.entraSinMfa && 'entra-mfa',
				data.pentest && 'pentest',
				data.mantenimiento && 'mantenimiento',
				data.modoDesarrollo && 'desarrollo',
				data.partnerFuera && 'partner',
				data.baja && 'baja',
				data.ca && 'ca',
				data.marca && 'marca',
				data.anfitrion && 'anfitrion',
				data.peticionesApi > 0 && 'peticiones',
				data.versionPorAprobar && 'aprobar-version',
				data.revisionVencida && 'revision-accesos',
				data.actualizacion?.version && 'actualizacion'
			] as (string | false | null | undefined)[]
		).filter(Boolean)
	);
	let indiceAviso = $state(0);
	const posicionAviso = $derived(Math.min(indiceAviso, Math.max(avisos.length - 1, 0)));
	const avisoActual = $derived(avisos[posicionAviso]);
	const pasarAviso = (paso: number) =>
		(indiceAviso = (posicionAviso + paso + avisos.length) % avisos.length);

	/* En un móvil el menú se abre encima de la página y se cierra al elegir. */
	let abierto = $state(false);
	let cuentaAbierta = $state(false);
	afterNavigate(() => {
		abierto = false;
		cuentaAbierta = false;
	});

	/* El desplegable de la cuenta se cierra al pulsar fuera o con Escape. */
	const cerrarCuenta = (e: Event) => {
		if (!cuentaAbierta) return;
		if (
			e instanceof KeyboardEvent
				? e.key === 'Escape'
				: !(e.target as Element).closest?.('.menu-cuenta')
		)
			cuentaAbierta = false;
	};
</script>

<svelte:window onclick={cerrarCuenta} onkeydown={cerrarCuenta} />

{#snippet icono(nombre: IconoMenu)}
	<svg class="menu-icono" viewBox="0 0 24 24" aria-hidden="true">
		{#each ICONOS_MENU[nombre] as d (d)}<path {d} />{/each}
	</svg>
{/snippet}

{#snippet marca()}
	<a class="marca" href={resolve('/')}>
		<img
			class="abeja"
			src={asset('abeja-64.webp')}
			srcset="{asset('abeja-64.webp')} 64w, {asset('abeja-192.webp')} 192w"
			sizes="34px"
			alt=""
			width="34"
			height="34"
		/>
		<b>Sugardaddy</b>
	</a>
{/snippet}

<!-- Enciende el tema Señalética (paquetes/estilo/senaletica.css) en toda la consola. -->
<div class="senaletica" hidden></div>

{#if data.usuario && data.cliente}
	<a class="salto" href="#contenido">Skip to main content</a>
	<div class="armazon">
		<header class="menu-movil">
			{@render marca()}
			<button
				class="menu-accion"
				type="button"
				aria-expanded={abierto}
				aria-controls="menu-lateral"
				onclick={() => (abierto = !abierto)}
			>
				{@render icono('menu')} Menu
			</button>
		</header>

		<button
			class="menu-fondo"
			class:abierto
			type="button"
			aria-label="Close menu"
			onclick={() => (abierto = false)}
		></button>

		<aside class="menu-lateral" class:abierto id="menu-lateral">
			{@render marca()}

			<!-- La cuenta, arriba: quién eres, tu zona horaria y salir, en un desplegable. -->
			<details class="menu-cuenta" bind:open={cuentaAbierta}>
				<summary class="menu-persona" title={data.usuario.nombre}>
					<span class="menu-inicial">{data.usuario.nombre.trim().charAt(0).toUpperCase()}</span>
					<span>
						<b>{data.usuario.nombre}</b>
						<small>{nombreRol(data.usuario.roles)}</small>
					</span>
					<svg class="menu-cuenta-flecha" viewBox="0 0 24 24" aria-hidden="true"
						><path d="m6 9 6 6 6-6" /></svg
					>
				</summary>
				<div class="menu-cuenta-panel">
					<SelectorZona guardada={data.zonaGuardada} navegador={data.zonaNavegador} />
					<div class="menu-cuenta-acciones">
						{#if data.usuario.oid?.startsWith('local:')}
							<a class="menu-accion" href={resolve('/account')}>{@render icono('cuenta')} Account</a
							>
						{/if}
						<form method="POST" action="/auth/logout">
							<button class="menu-accion">{@render icono('salir')} Sign out</button>
						</form>
					</div>
				</div>
			</details>

			<p class="menu-nodo" title="{data.cliente.nombre} · {data.cliente.nodo}">
				{#if data.logo}
					<img class="logo" src="/marca/logo?h={data.logo}" alt="" />
				{/if}
				<span class="menu-punto"></span>
				<span>{data.cliente.nombre} · <span class="mono">{data.cliente.nodo}</span></span>
			</p>

			{#if puede(data.usuario.roles, 'desplegar')}
				<div class="menu-botones">
					<a class="menu-boton principal" href="/decoys/catalog">New honeypot</a>
					{#if esAdmin}
						<a class="menu-boton" href="/sensors?tab=install">Install sensor</a>
					{/if}
				</div>
			{/if}

			<nav class="menu-grupos" aria-label="Main menu">
				{#each grupos as g (g.titulo)}
					<div class="menu-grupo">
						<span class="menu-grupo-titulo">{g.titulo}</span>
						{#each g.entradas as e (e.texto)}
							<a href="{e.href}{e.hash ?? ''}" aria-current={actual(e) ? 'page' : undefined}>
								{@render icono(e.icono)}
								{e.texto}
								{#if e.texto === 'Settings' && data.peticionesApi > 0}
									<span class="menu-globo mono" title="Deployment requests awaiting approval"
										>{data.peticionesApi}</span
									>
								{/if}
							</a>
						{/each}
					</div>
				{/each}
			</nav>
		</aside>

		<div class="zona">
			{#if avisos.length}<div class="franja">
					<div class="franja-aviso">
						{#if avisoActual === 'emergencia'}
							<p class="emergencia">
								Emergency sign-in ({data.usuario.nombre}). It lasts one hour and everything you do
								is recorded in the audit logs.
							</p>
						{/if}

						{#if avisoActual === 'acceso'}
							<p class="emergencia">
								{#if data.acceso.estado === 'restringida'}
									{#if data.acceso.cortafuegosMotivo === 'sin-noticias'}
										The console is limited to a list of addresses, but the node has not confirmed
										that this machine's firewall applies it (its updater is stopped or out of date):
										until it does, anyone who reaches the machine may still find the console port.
									{:else}
										The console is limited to a list of addresses, but this machine's firewall does
										not apply it: anyone who reaches the machine can still find the console port.
									{/if}
								{:else if data.acceso.emergencia}
									The console was opened to everyone from the machine itself, for 24 hours.
								{:else}
									Anyone who reaches this machine can see the console, and that it sits next to the
									honeypots.
								{/if}
								{#if esAdmin}<a href="/settings/access">Choose who can open it</a>{:else}Ask an
									administrator to limit who can open it.{/if}
							</p>
						{/if}

						{#if avisoActual === 'partner' && data.partnerFuera}
							<p class="emergencia">
								{#if data.partnerFuera.motivo === 'caducado'}
									The decoy certificate of partner {data.partnerFuera.partner} expired on {fechaLarga(
										data.partnerFuera.caduca
									)}.
								{:else if data.partnerFuera.motivo === 'revocado'}
									SeguridadSI has revoked the decoy certificate of partner {data.partnerFuera
										.partner}.
								{:else}
									Partner {data.partnerFuera.partner} no longer distributes its honeypots to this node.
								{/if}
								{data.partnerFuera.trampas === 0
									? 'Its honeypots cannot be deployed'
									: data.partnerFuera.trampas === 1
										? 'Its honeypot is stopped and cannot be deployed'
										: `Its ${data.partnerFuera.trampas} honeypots are stopped and cannot be deployed`}
								{data.partnerFuera.motivo === 'caducado'
									? 'until the partner renews it.'
									: data.partnerFuera.motivo === 'revocado'
										? 'until the partner gets a new certificate.'
										: 'until the partner distributes them again.'}
								Honeypots from SeguridadSI are not affected. Contact your partner.
							</p>
						{/if}

						{#if avisoActual === 'ca'}
							<p class="actualizacion">
								{#if data.ca === 'fallida'}
									Switching the console to its new certificate root failed: nothing changed on the
									computers.
								{:else if data.ca === 'cambiando'}
									The console is switching to its new certificate root.
								{:else}
									The console has a new certificate root that only works for this console. Install
									it on the computers that open the console, then confirm.
								{/if}
								<a href="/settings/certificate">Review</a>
							</p>
						{/if}

						{#if avisoActual === 'baja' && data.baja}
							<p class="emergencia">
								This node was offboarded from {data.operador} Central on {fechaLarga(
									data.baja.baja
								)}. Unless the offboarding is undone, from {fechaLarga(data.baja.pasa)} it will move to
								the free Community edition and keep receiving security updates automatically. Paid honeypots
								stop when the license ends. Contact {data.operador} if this is not expected.
							</p>
						{/if}

						{#if avisoActual === 'marca' && data.marca}
							<p class="emergencia">
								{#if data.marca.registro}
									{data.marca.registro}.
								{:else if data.marca.estado === 'retenida'}
									Version {data.marca.ultima} was published by SeguridadSI some time ago and this node
									has not received it: whoever manages updates may be holding it back.
								{:else}
									This node has no fresh signed release timestamp: it cannot tell whether it is
									being held on an old version.
								{/if}
								Check with SeguridadSI.
							</p>
						{/if}

						{#if avisoActual === 'aprobar-version'}
							<p class="actualizacion">
								Version {data.versionPorAprobar} is signed and waiting for your approval before it is
								installed.
								<a href="/settings?tab=updates">Review</a>
							</p>
						{/if}
						{#if avisoActual === 'anfitrion' && data.anfitrion}
							<p class="actualizacion">
								{#if data.anfitrion.docker}
									Docker on the node machine is {data.anfitrion.docker.version}, older than {data
										.anfitrion.docker.fijada}, the version this release was tested with.
									{data.anfitrion.appliance
										? 'The appliance updates it by itself; if this stays, check Settings → Host.'
										: 'Update Docker on this machine (it is managed by you).'}
								{:else}
									The strict host firewall is not in place: {data.anfitrion.estricto}.
								{/if}
								<a href="/settings/host">Review</a>
							</p>
						{/if}
						{#if avisoActual === 'peticiones'}
							<p class="actualizacion">
								{data.peticionesApi === 1
									? 'An AI agent is asking for approval to deploy decoys.'
									: `${data.peticionesApi} deployment requests from AI agents are waiting for approval.`}
								Nothing is deployed until an administrator approves.
								<a href="/settings/api?tab=requests">Review</a>
							</p>
						{/if}

						{#if avisoActual === 'pentest' && data.pentest}
							<p class="pentest">
								Pentest mode "{data.pentest.nombre}" until {diaHora(data.pentest.hasta)}: activity
								from {data.pentest.ips.length ? data.pentest.ips.join(', ') : 'any IP'} does not raise
								alerts and is not blocked.
								<a href="/sources/pentest/{data.pentest.id}">View</a>
							</p>
						{/if}

						{#if avisoActual === 'mantenimiento' && data.mantenimiento}
							<p class="pentest">
								Maintenance window "{data.mantenimiento.nombre}" until {diaHora(
									data.mantenimiento.hasta
								)}: health alerts for {data.mantenimiento.alcance} are held back. Attacks still alert.
								<a href="/maintenance/{data.mantenimiento.id}">View</a>
							</p>
						{/if}

						{#if avisoActual === 'soporte' && data.soporte?.estado === 'abierto'}
							<p class="soporte">
								{#if data.usuario.soporte}
									You are signed in with the support access opened by {data.cliente.nombre}, as {data
										.soporte.rol}{#if data.soporte.hasta}, until
										{fechaHora(data.soporte.hasta)}{/if}.
								{:else}
									{data.operador} has support access ({nombreRol(
										data.soporte.rol ? [data.soporte.rol] : []
									)}){#if data.soporte.hasta}
										until {fechaHora(data.soporte.hasta)}{/if}.{#if data.soportePorCaducar}
										It expires soon{data.soporteBanca
											? ''
											: ': renew it in Settings if they still need it'}.{/if}
									<a href="/settings?tab=recovery#soporte">Manage</a>
								{/if}
							</p>
						{:else if avisoActual === 'soporte'}
							<p class="soporte">
								{data.operador} is requesting support access.
								<a href="/settings?tab=recovery#soporte">Review</a>
							</p>
						{/if}

						{#if avisoActual === 'revision-accesos'}
							<p class="soporte">
								The quarterly access review is overdue: check who has access to this console and
								confirm the list.
								<a href="/settings/access-review">Review access</a>
							</p>
						{/if}

						{#if avisoActual === 'entra-mfa'}
							<p class="soporte">
								Your Microsoft sign-in does not require MFA: configure Conditional Access, then turn
								on enforcement.
								<a href="/settings?tab=access#entra-mfa">Turn on enforcement</a>
							</p>
						{/if}

						{#if avisoActual === 'desarrollo'}
							<p class="desarrollo">
								Development mode: Entra ID is not configured, so everyone signs in as an
								administrator.
							</p>
						{/if}

						{#if avisoActual === 'actualizacion'}
							<p class="actualizacion">
								{#if data.autoActualizar.activo}
									A new version is available ({data.actualizacion.version}); your node will update
									itself.
								{:else}
									A new version is available ({data.actualizacion.version}).
									<a
										href="https://github.com/Seguridadsi/sugardaddy/blob/main/docs/INSTALL.md#update"
										rel="noopener noreferrer">How to update</a
									>
									{#if data.community}or <a href="/settings?tab=updates#actualizaciones"
											>turn on automatic updates</a
										>{/if}.
								{/if}
							</p>
						{/if}
					</div>
					{#if avisos.length > 1}
						<div class="franja-pasar" role="group" aria-label="Notices">
							<button type="button" aria-label="Previous notice" onclick={() => pasarAviso(-1)}
								>‹</button
							>
							<span class="mono">{posicionAviso + 1}/{avisos.length}</span>
							<button type="button" aria-label="Next notice" onclick={() => pasarAviso(1)}>›</button
							>
						</div>
					{/if}
				</div>{/if}

			<main class="contenido" id="contenido" tabindex="-1">
				{@render children()}
				<!-- El país y la red de cada IP salen de las bases de DB-IP, cuya licencia pide citarlas. -->
				{#if data.geo}
					<footer class="pie">
						IP geolocation:
						<a href="https://db-ip.com" rel="noopener noreferrer">DB-IP</a>, licensed under
						<a href="https://creativecommons.org/licenses/by/4.0/deed.en" rel="noopener noreferrer"
							>CC BY 4.0</a
						>.
					</footer>
				{/if}
			</main>
		</div>
	</div>
{:else}
	{@render children()}
{/if}

<style>
	/* Solo se ve al enfocarlo con el teclado: salta el menú lateral. */
	.salto {
		position: absolute;
		left: 12px;
		top: -48px;
		z-index: 100;
		padding: 8px 14px;
		background: var(--surface);
		color: var(--ink);
		border: 1px solid var(--line);
		border-radius: 6px;
		font-weight: 600;
		text-decoration: none;
	}

	.salto:focus {
		top: 12px;
	}

	.contenido:focus {
		outline: none;
	}

	.abeja {
		display: block;
	}

	/* La franja de avisos es negra, como el menú: lo que pasa en la máquina. */
	.franja {
		display: flex;
		align-items: stretch;
		background: #111;
		color: #f4f1e8;
		border-bottom: 0;
	}

	.franja-aviso {
		flex: 1;
		min-width: 0;
	}

	.franja-pasar {
		display: flex;
		flex: none;
		align-items: center;
		gap: 4px;
		padding: 0 8px;
		font-size: 12px;
		color: #c9c4b6;
		border-left: 1px solid #2e2d2a;
	}

	.franja-pasar button {
		padding: 2px 8px;
		border: 0;
		border-radius: var(--r-sm);
		background: none;
		color: inherit;
		font: inherit;
		font-size: 15px;
		cursor: pointer;
	}

	.franja-pasar button:hover {
		background: var(--accent);
		color: #111;
	}

	.emergencia {
		margin: 0;
		padding: 7px 20px;
		font-size: 12.5px;
		font-weight: 600;
		/* Se ve sin gritar: fondo apenas teñido y la barra en el borde. */
		/* Cinta de peligro a la izquierda, como la de una zona acotada. */
		background: #111;
		color: #f4f1e8;
		padding-left: 64px;
		background-image: repeating-linear-gradient(-45deg, var(--accent) 0 10px, #111 10px 20px);
		background-size: 44px 100%;
		background-repeat: no-repeat;
	}

	.emergencia :global(a) {
		color: var(--accent);
		text-decoration-color: var(--accent);
	}

	.emergencia :global(a:hover) {
		color: #111;
	}

	.pentest {
		margin: 0;
		padding: 7px 20px;
		font-size: 12.5px;
		font-weight: 600;
		background: color-mix(in oklab, var(--warn) 16%, var(--surface));
		color: var(--warn);
	}

	.pentest a {
		color: inherit;
	}

	.soporte {
		margin: 0;
		padding: 7px 20px;
		font-size: 12.5px;
		font-weight: 600;
		background: color-mix(in oklab, var(--s-media) 16%, var(--surface));
		color: var(--s-media);
	}

	.soporte a {
		color: inherit;
		margin-left: 6px;
	}

	.desarrollo {
		margin: 0;
		padding: 7px 20px;
		font-size: 12.5px;
		font-weight: 600;
		background: color-mix(in oklab, var(--warn) 16%, var(--surface));
		color: var(--warn);
	}

	.actualizacion {
		margin: 0;
		padding: 7px 20px;
		font-size: 12.5px;
		font-weight: 600;
		background: color-mix(in oklab, var(--ok) 16%, var(--surface));
		color: var(--ok);
	}

	.actualizacion a {
		color: inherit;
		margin-left: 6px;
		font-weight: 700;
	}

	/*
	 * Todos los avisos sobre la franja negra: texto claro y una barra de su
	 * color a la izquierda (miel: hay que hacer algo; azul: soporte; verde: novedad).
	 */
	.pentest,
	.soporte,
	.desarrollo,
	.actualizacion {
		background: transparent;
		color: #f4f1e8;
		padding-left: 24px;
		box-shadow: inset 5px 0 0 var(--tono);
	}

	.pentest,
	.desarrollo {
		--tono: var(--accent);
	}

	.soporte {
		--tono: #5b8cff;
	}

	.actualizacion {
		--tono: #3fb860;
	}

	.pentest a,
	.soporte a,
	.actualizacion a {
		color: var(--accent);
	}

	.logo {
		height: 18px;
		max-width: 72px;
		object-fit: contain;
	}

	.pie {
		margin-top: 32px;
		font-size: 12px;
		color: var(--ink-3);
	}

	.pie a {
		color: inherit;
	}
</style>

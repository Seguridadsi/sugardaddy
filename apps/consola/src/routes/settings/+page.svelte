<script lang="ts">
	import { tick } from 'svelte';
	import { enhance } from '$app/forms';
	import { resolve } from '$app/paths';
	import { sinVaciar } from '#lib/guardar.ts';
	import { page } from '$app/state';
	import { sinLlavePorIp } from '#lib/llave-por-ip.ts';
	import { nombreRol } from '#lib/permisos.ts';
	import { fechaCorta, fechaHora, fechaLarga, horaCorta } from '#lib/fechas-pantalla.ts';
	import { haceCuanto } from '#lib/formato.ts';
	import EntraPropio from '#lib/components/EntraPropio.svelte';
	import OidcPropio from '#lib/components/OidcPropio.svelte';
	import SoporteAcceso from '#lib/components/SoporteAcceso.svelte';
	import MigrarEntra from '#lib/components/MigrarEntra.svelte';
	import MenuAjustes from '#lib/components/MenuAjustes.svelte';
	import { GRUPOS_AJUSTES, type GrupoAjustes } from '#lib/ajustes-menu.ts';
	import {
		describirVentana,
		lineasEnv,
		nombreDia,
		plantillaDe,
		sueloActivo,
		zonaDelNavegador
	} from '#lib/politica-actualizacion.ts';

	let { data, form } = $props();
	/* La ventana horaria del formulario de la política de cambios (una como mucho). */
	const ventanaGuardada = $derived(data.politica.ventanas?.[0] ?? null);
	let ventanaActiva = $state(false);
	$effect.pre(() => {
		ventanaActiva = !!ventanaGuardada;
	});
	/* Sin zona guardada, la del navegador de quien la pone. */
	const zonaNavegador = zonaDelNavegador();
	const plantillaPolitica = $derived(JSON.stringify(plantillaDe(data.politica), null, 2));
	const descargarPlantilla = () => {
		const url = URL.createObjectURL(new Blob([plantillaPolitica], { type: 'application/json' }));
		const a = document.createElement('a');
		a.href = url;
		a.download = 'sugardaddy-update-policy.json';
		a.click();
		URL.revokeObjectURL(url);
	};
	const c = $derived(data.canal);

	/* Tamaños en unidades legibles (base 1000, como los discos). */
	const tam = (n: number) =>
		n >= 1e9
			? (n / 1e9).toFixed(1) + ' GB'
			: n >= 1e6
				? (n / 1e6).toFixed(0) + ' MB'
				: n >= 1e3
					? (n / 1e3).toFixed(0) + ' KB'
					: n + ' B';
	const miles = (n: number) => n.toLocaleString('en-GB');
	const reg = $derived(data.registro);

	/*
	 * El menú de la página: cada bloque pertenece a un grupo y solo se ve el
	 * grupo elegido. El grupo va en la dirección (?tab=), así funciona sin
	 * JavaScript y aguanta una recarga. Los bloques ocultos siguen en la página
	 * (atributo hidden), de modo que ningún formulario pierde lo escrito.
	 */
	const GRUPOS = GRUPOS_AJUSTES;
	type Grupo = GrupoAjustes;
	const esGrupo = (x: string | null): x is Grupo => GRUPOS.some((g) => g.id === x);

	/* Los enlaces que llegan de otras páginas apuntan a un bloque (#central…). */
	const GRUPO_DEL_ANCLA: Record<string, Grupo> = {
		dominio: 'general',
		'perfil-bancario': 'general',
		soporte: 'recovery',
		'free-registration': 'general',
		'version-notices': 'general',
		actualizaciones: 'updates',
		'politica-actualizacion': 'updates',
		acceso: 'access',
		certificado: 'access',
		entra: 'access',
		oidc: 'access',
		'segundo-factor': 'access',
		'recuperacion-panel': 'recovery',
		central: 'central',
		'clave-balizas': 'central',
		latido: 'central',
		'usage-statistics': 'usage'
	};
	let porAncla = $state<Grupo | null>(null);
	$effect(() => {
		void page.url.href;
		const ancla = location.hash.slice(1);
		porAncla = GRUPO_DEL_ANCLA[ancla] ?? null;
		/* El bloque estaba oculto cuando el navegador quiso ir a él. */
		if (porAncla) tick().then(() => document.getElementById(ancla)?.scrollIntoView());
	});

	const grupo = $derived.by((): Grupo => {
		const pedido = page.url.searchParams.get('tab');
		if (esGrupo(pedido)) return pedido;
		if (porAncla) return porAncla;
		return page.url.searchParams.has('entra') || page.url.searchParams.has('oidc')
			? 'access'
			: 'general';
	});
	const oculto = (g: Grupo) => grupo !== 'all' && grupo !== g;
</script>

<svelte:head>
	<title>Settings — Sugardaddy</title>
</svelte:head>

<div class="cabecera">
	<h1>Settings</h1>
</div>

<MenuAjustes actual={grupo} />

{#if form?.mensaje}<p class="mensaje" role="status">{form.mensaje}</p>{/if}
{#if form?.error}<p class="error" role="alert">{form.error}</p>{/if}

<section class="panel bloque" id="acceso" hidden={oculto('access')}>
	<h2>Console access</h2>
	<p class="ayuda">
		{#if data.acceso.estado === 'restringida'}
			Only the addresses in your list can open this console{#if data.acceso.cortafuegosMal}, but
				this machine's firewall does not apply the list{/if}.
		{:else}
			Anyone who reaches this machine can see the console.
		{/if}
	</p>
	<a class="boton" href="/settings/access">Choose who can open the console</a>
</section>

<section class="panel bloque" id="certificado" hidden={oculto('access')}>
	<h2>Console certificate</h2>
	<p class="ayuda">
		{#if data.ca === 'pendiente' || data.ca === 'fallida'}
			A new root for the console certificate is waiting to be installed on your computers.
		{:else if data.ca === 'cambiando'}
			The console is switching to its new certificate root.
		{:else}
			The root your computers need to trust so the browser does not warn about this console.
		{/if}
	</p>
	<a class="boton" href="/settings/certificate">View the certificate root</a>
</section>

<section class="panel bloque" id="perfil-bancario" hidden={oculto('general')}>
	<h2>Banking profile</h2>
	<p class="ayuda">
		The settings a bank's change management and access control ask for, applied at once. Each one
		can still be changed on its own, and every change is recorded in the audit log.
	</p>
	<ul class="banca">
		<li>
			<span class="estado-banca {data.banca.politica ? 'bien' : 'mal'}"
				>{data.banca.politica ? 'On' : 'Off'}</span
			>
			<b>Updates:</b> an administrator approves each version, no earlier than 72 hours after it is
			published.
			<a href="?tab=updates#politica-actualizacion">Update policy</a>
		</li>
		<li>
			<span class="estado-banca {data.banca.soporte ? 'bien' : 'mal'}"
				>{data.banca.soporte ? 'On' : 'Off'}</span
			>
			<b>{data.operador} support:</b> just-in-time, each request approved separately for 4 hours at
			most, recorded and closed automatically.
			<a href="?tab=recovery#soporte">Support access</a>
		</li>
		<li>
			<span class="estado-banca {data.banca.separacion ? 'bien' : 'mal'}"
				>{data.banca.separacion ? 'On' : 'Off'}</span
			>
			<b>Credentials:</b> administrators cannot reveal captured credentials, even with the credential
			viewer role. Only people who hold that role without being administrators can.
		</li>
	</ul>
	<div class="acciones">
		{#if data.banca.completo}
			<p class="bien">In place.</p>
		{:else}
			<form method="POST" action="?/perfilBanca" use:enhance>
				<button class="boton principal">Apply the banking profile</button>
			</form>
		{/if}
		<form method="POST" action="?/separacionCredenciales" use:enhance>
			<input type="hidden" name="activa" value={data.banca.separacion ? 'no' : 'si'} />
			<button class="boton"
				>{data.banca.separacion
					? 'Let administrators reveal credentials'
					: 'Separate the credential role'}</button
			>
		</form>
	</div>
</section>

<section class="panel bloque" id="dominio" hidden={oculto('general')}>
	<h2>Your company domain</h2>
	<p class="ayuda">
		With it, new honeypots suggest names similar to those on your network instead of the factory
		defaults. You can change them on each honeypot.
	</p>
	<form method="POST" action="?/identidad" use:enhance class="dominio">
		<input
			name="dominio"
			required
			value={data.dominioSugerido}
			placeholder="company.com"
			autocomplete="off"
			spellcheck="false"
			aria-label="Your company domain"
		/>
		<button class="boton">Save</button>
	</form>
	{#if data.dominioGuardado}
		<form
			method="POST"
			action="?/quitarIdentidad"
			use:enhance
			onsubmit={(e) => {
				if (
					!confirm(
						`Remove ${data.dominioGuardado}? Honeypots you already have keep their names, and new ones will use the factory defaults.`
					)
				)
					e.preventDefault();
			}}
		>
			<button class="boton secundario">Remove the domain</button>
		</form>
	{/if}
	{#if data.ejemplosDominio.length}
		<p class="ayuda">
			For example: {#each data.ejemplosDominio as e, i (e)}{i ? ', ' : ''}<code>{e}</code>{/each}.
		</p>
	{/if}
	{#if data.trampasDeFabrica.length}
		<form method="POST" action="?/aplicarIdentidad" use:enhance>
			<p class="ayuda">
				You can apply it to the honeypots you already have. They restart for a few seconds. Anything
				you changed by hand is left alone, and so are honeypots marked External, which do not
				advertise your company name.
			</p>
			<ul class="cambios">
				{#each data.trampasDeFabrica as t (t.nombre)}
					<li>
						<strong>{t.nombre}</strong>:
						{#each t.cambios as c, i (c.campo)}{i ? '; ' : ''}{c.campo}: {c.antes || '(empty)'} →
							<code>{c.despues}</code>{/each}
					</li>
				{/each}
			</ul>
			<button class="boton">Apply the domain to these honeypots</button>
		</form>
	{/if}
</section>

{#if reg}
	<section class="panel bloque" id="free-registration" hidden={oculto('general')}>
		<h2>Free registration</h2>
		{#if !reg.verificable}
			<p class="ayuda">
				The free honeypots cannot be activated on this node: it lacks the key to verify their
				license. The rest of Sugardaddy works normally.
			</p>
		{:else}
			{#if reg.estado === 'vigente' && reg.caduca}
				<p>
					The free honeypots are active: {reg.trampas.join(', ')}. The license is valid until {fechaLarga(
						reg.caduca
					)} and renews itself.
					{#if reg.funcionaHasta && reg.funcionaHasta !== reg.caduca}If it cannot renew, decoys
						already deployed keep running until {fechaLarga(reg.funcionaHasta)}.{/if}
				</p>
				{#if reg.fallo}<p class="aviso">Last renewal: {reg.fallo}</p>{/if}
				{#if data.autoActualizar.activo}
					<p class="ayuda">
						Automatic updates are on, so when it checks for a new version this console also tells
						SeguridadSI which version it is running, and nothing else. You can turn them off under
						<a href="/settings?tab=updates#actualizaciones">Updates</a>.
					</p>
				{/if}
			{:else}
				{#if reg.estado === 'caducada' && reg.caduca}
					<p class="aviso">
						The license of the free honeypots expired on {fechaLarga(reg.caduca)}.
						{#if reg.funcionaHasta && Date.parse(reg.funcionaHasta) >= data.ahora}
							Free honeypots already deployed keep running until {fechaLarga(reg.funcionaHasta)},
							but you cannot deploy new ones or change them.
						{:else}
							The free honeypots have stopped.
						{/if}
						The rest of the node is not affected. It renews itself if the node has internet access; otherwise,
						activate them again or paste a new code.
					</p>
					{#if reg.fallo}<p class="ayuda">Last renewal: {reg.fallo}</p>{/if}
					<form method="POST" action="?/renovarRegistro" use:enhance>
						<button class="boton">Renew now</button>
					</form>
				{:else if reg.estado === 'invalida'}
					<p class="aviso">The saved license is not valid. Activate the free honeypots again.</p>
				{:else}
					<p>
						Activate these honeypots at no cost: {reg.trampas.join(', ')}. No email is needed.
						Automatic updates do not depend on this: they are on for every node.
					</p>
				{/if}
				<form method="POST" action="?/activarGratis" use:enhance class="codigo-registro">
					<!-- La primera capa del art. 13 RGPD para el registro sin correo. -->
					<p class="ayuda">
						To issue and renew their license, SeguridadSI (Molina y Asociados, S. Coop.) stores the
						name and version of this node, the version of the terms you accept and the IP address
						this node sends the request from. No email or personal name is sent. The legal basis is
						your acceptance of the registration honeypot terms; for the IP address, our legitimate
						interest in preventing abuse. While automatic updates are on, this node also reports the
						version it runs each time it checks for a new one; you can turn automatic updates off
						under Updates. Once active, it also shares the IP addresses of AI attack agents its
						honeypots recognise, with the agent name, the honeypot type and the time, for
						SeguridadSI's open threat lists, on the basis of our legitimate interest; you can turn
						that off here too. We keep the registration while it renews and for {reg.plazos.meses} months
						after its last license expires, and the IP address for {reg.plazos.diasIp} days. The data
						is stored in Microsoft Azure in Spain and is not shared with anyone. You can exercise your
						rights by writing to
						<a href="mailto:contacto@seguridadsi.com">contacto@seguridadsi.com</a>, and you can
						complain to the Spanish Data Protection Agency (AEPD).
						{#if reg.web}More in the
							<a href={reg.web.privacidad} target="_blank" rel="noopener noreferrer"
								>privacy policy</a
							>.{/if}
					</p>
					<label class="casilla">
						<input type="checkbox" name="condiciones" required />
						{#if reg.web}
							<span
								>I accept the <a
									href={reg.web.condiciones}
									target="_blank"
									rel="noopener noreferrer">registration honeypot terms</a
								>
								and have read the
								<a href={reg.web.privacidad} target="_blank" rel="noopener noreferrer"
									>privacy policy</a
								>.</span
							>
						{:else}
							<span>I accept the registration honeypot terms and have read the privacy policy.</span
							>
						{/if}
					</label>
					<button class="boton principal">Activate free honeypots</button>
				</form>
			{/if}

			{#if reg.estado === 'vigente' || reg.estado === 'caducada'}
				<form
					method="POST"
					action="?/compartirAgentes"
					use:enhance
					class="fila-registro"
					id="share-ai-agents"
				>
					{#if reg.compartir}
						<span>
							<strong>Share AI attack agent addresses</strong> is on. When a honeypot recognises an AI
							attack agent, this node sends SeguridadSI only its IP address, the agent name from a closed
							list, the honeypot type and the time. Never events, passwords, commands or anything about
							you beyond the registration. They go into SeguridadSI's open threat lists. The legal basis
							is our legitimate interest in protecting networks.
						</span>
						<button class="boton" type="submit">Turn off</button>
					{:else}
						<input type="hidden" name="activar" value="on" />
						<span>
							<strong>Share AI attack agent addresses</strong> is off. Turned on, this node sends SeguridadSI
							only the IP address, the agent name, the honeypot type and the time of each AI attack agent
							its honeypots recognise.
						</span>
						<button class="boton" type="submit">Turn on</button>
					{/if}
				</form>
			{/if}

			<div class="tarjeta-correo" id="version-notices">
				<h3>Get version notices by email</h3>
				{#if reg.correo}
					<p>
						This registration uses <strong>{reg.correo}</strong>. To use another address, request a
						code below.
					</p>
				{:else}
					<p class="ayuda">
						Optional. Add an email address to receive notices of new versions and, if you choose,
						product news. The free honeypots work without it.
					</p>
				{/if}
				<form method="POST" action="?/pedirRegistro" use:enhance class="dominio">
					<input
						type="email"
						name="correo"
						required
						maxlength="254"
						value={form?.correoRegistro ?? ''}
						placeholder="you@company.com"
						autocomplete="email"
						aria-label="Your email"
					/>
					<button class="boton">Request code</button>
				</form>
				<p class="ayuda">
					Your email and the name and version of this node are sent to SeguridadSI. You will receive
					a code by email to enter here.
					{#if reg.web}See the
						<a href={reg.web.privacidad} target="_blank" rel="noopener noreferrer">privacy policy</a
						>.{/if}
				</p>
				{#if reg.pendiente}
					<form method="POST" action="?/canjearRegistro" use:enhance class="codigo-registro">
						<label>
							Code sent to {reg.pendiente}
							<input
								name="codigo"
								required
								maxlength="40"
								class="mono"
								spellcheck="false"
								autocomplete="one-time-code"
								placeholder="XXXXX-XXXXX"
							/>
						</label>
						<!-- La primera capa del art. 13 RGPD, como en /register/confirm de la web. -->
						<p class="ayuda">
							SeguridadSI (Molina y Asociados, S. Coop.) will store your email, the IP address this
							node sends the request from and the name and version of this node, to activate and
							renew your free registration and to notify you of anything that affects how it works.
							The legal basis is your acceptance of the registration honeypot terms; for the IP
							address, our legitimate interest in preventing abuse; for news, your consent. We keep
							your registration while you renew it and for {reg.plazos.meses} months after your last licence
							expires, and the IP address for {reg.plazos.diasIp} days. The data is stored in Microsoft
							Azure in Spain and is not shared with anyone. You can access, correct or delete it, or object,
							by writing to
							<a href="mailto:contacto@seguridadsi.com">contacto@seguridadsi.com</a>, and you can
							complain to the Spanish Data Protection Agency (AEPD).
							{#if reg.web}More in the
								<a href={reg.web.privacidad} target="_blank" rel="noopener noreferrer"
									>privacy policy</a
								>.{/if}
						</p>
						{#if reg.estado === 'sin' || reg.estado === 'invalida'}
							<label class="casilla">
								<input type="checkbox" name="condiciones" required />
								{#if reg.web}
									<span
										>I have read and accept the <a
											href={reg.web.condiciones}
											target="_blank"
											rel="noopener noreferrer">registration honeypot terms</a
										>.</span
									>
								{:else}
									<span>I have read and accept the registration honeypot terms.</span>
								{/if}
							</label>
						{/if}
						<label class="casilla">
							<input type="checkbox" name="novedades" />
							<span>
								Send me version notices and product news by email. This is optional, and you can
								unsubscribe at any time.
							</span>
						</label>
						<button class="boton principal">Confirm email</button>
					</form>
				{/if}
			</div>

			<details class="codigo-web">
				<summary>I have an activation code from the website</summary>
				<form method="POST" action="?/activarRegistro" use:enhance class="codigo-registro">
					<label>
						Activation code
						<textarea
							name="codigo"
							rows="3"
							required
							class="mono"
							spellcheck="false"
							autocomplete="off"
							placeholder="SDR1.…"></textarea>
					</label>
					<button class="boton">Enable</button>
				</form>
			</details>
		{/if}
	</section>
{/if}

<section class="panel bloque" id="actualizaciones" hidden={oculto('updates')}>
	<h2>Version and updates</h2>
	<p class="version-actual">
		You are on version <b class="mono">{data.version}</b>
		{#if data.actualizacion.estado === 'pendiente' && data.espera.motivo === 'aprobacion'}
			· <b class="mono aviso">{data.actualizacion.version}</b> is signed and verified, waiting for your
			approval
		{:else if data.actualizacion.estado === 'pendiente' && data.espera.motivo === 'retardo'}
			· <b class="mono aviso">{data.actualizacion.version}</b> is signed and verified, waiting for
			the minimum delay{#if data.espera.hasta}&nbsp;(until {fechaHora(data.espera.hasta)}){/if}
		{:else if data.actualizacion.estado === 'pendiente' && data.espera.motivo === 'ventana'}
			· <b class="mono aviso">{data.actualizacion.version}</b> is signed and verified, waiting for
			the update window{#if data.espera.hasta}&nbsp;(opens {fechaHora(data.espera.hasta)}){:else},
				which does not open in the next 8 days{/if}
		{:else if data.actualizacion.estado === 'pendiente'}
			· <b class="mono aviso">{data.actualizacion.version}</b> is signed and verified, waiting for the
			updater
		{:else if data.actualizacion.estado === 'aplicando'}
			· installing <b class="mono aviso">{data.actualizacion.version}</b>
		{:else if data.actualizacion.estado === 'fallida'}
			· <b class="mal">{data.actualizacion.version} failed and was rolled back</b>
			{#if data.actualizacion.detalle}<span class="mono">{data.actualizacion.detalle}</span>{/if}
		{:else if data.disponible}
			· <b class="aviso">a new version is available: <span class="mono">{data.disponible}</span></b>
		{:else if data.gestionado || data.autoActualizar.activo || data.buscarActualizaciones}
			· up to date
		{/if}
		{#if c?.estado?.despliegueEnPausa}· rollout paused{/if}
	</p>
	{#if data.finSoporte}
		<p class="fin-soporte">
			Security support until <b class="mono">{data.finSoporte}</b> (EU Cyber Resilience Act)
		</p>
	{/if}

	{#if data.actualizacion.estado === 'pendiente' && data.politicaEfectiva.modo === 'manual'}
		<div class="aprobar-version">
			<p>
				Version <b class="mono">{data.actualizacion.version}</b>
				{#if data.pendienteFirmada?.publicada}was published {fechaHora(
						data.pendienteFirmada.publicada
					)}{/if}{#if data.pendienteFirmada?.urgente}
					and is <b class="aviso">marked as an urgent security fix</b>: it skips the minimum delay
					once approved{/if}.
			</p>
			{#if data.aprobacion}
				<p class="ayuda">
					Approved by {data.aprobacion.quien} on {fechaHora(data.aprobacion.cuando)}.
				</p>
			{:else}
				<form method="POST" action="?/aprobarActualizacion" use:enhance={sinVaciar}>
					<input type="hidden" name="version" value={data.actualizacion.version} />
					<button class="boton">Approve version {data.actualizacion.version}</button>
				</form>
			{/if}
		</div>
	{/if}

	{#if data.gestionado}
		<p class="ayuda">
			This node is enrolled in the {data.operador} Central: new versions arrive signed by it and are installed
			according to the update policy below.
		</p>
	{:else}
		<form method="POST" action="?/comprobarVersion" use:enhance={sinVaciar} class="fila-registro">
			<span>
				{#if !data.comprobada}
					This node has not checked for a new version yet.
				{:else if data.comprobada.rechazada}
					Last checked {fechaHora(data.comprobada.cuando)}:
					<b class="mal">the published version was not accepted</b>
					({data.comprobada.rechazada}).
				{:else if !data.comprobada.red}
					Last checked {fechaHora(data.comprobada.cuando)}:
					<b class="aviso">the update server could not be reached</b>.
				{:else}
					Last checked {fechaHora(data.comprobada.cuando)}{#if data.comprobada.version}: the
						published version is <b class="mono">{data.comprobada.version}</b>{/if}.
				{/if}
				It checks on start and every 6 hours.
			</span>
			<button class="boton">Check now</button>
		</form>
		<h3>Automatic updates</h3>
		<form method="POST" action="?/autoActualizar" use:enhance={sinVaciar} class="fila-registro">
			{#if data.autoActualizar.activo}
				<span>
					<b>On.</b> Every signed version published for Community is checked against the publisher's key
					and installed by the updater, following the update policy below. No registration or email is
					needed.
				</span>
				<button class="boton" type="submit">Turn off</button>
			{:else}
				<input type="hidden" name="activar" value="on" />
				<span>
					<b class="aviso">Off.</b> Security fixes are only published in the latest version: with automatic
					updates off, you have to install each one yourself.
				</span>
				<button class="boton" type="submit">Turn on</button>
			{/if}
		</form>
		<h3>Notify only</h3>
		<p>
			With or without automatic updates, the console periodically checks for a newer published
			version and notifies you at the top of the page.
		</p>
		<form method="POST" action="?/buscarActualizaciones" use:enhance={sinVaciar}>
			<label class="interruptor">
				<input type="checkbox" name="buscar" checked={data.buscarActualizaciones} />
				<span><b>Notify me of new versions</b></span>
			</label>
			<button class="boton" type="submit">Save</button>
		</form>
	{/if}
</section>

{#if data.sbom.length}
	<section class="panel bloque" id="sbom" hidden={oculto('updates')}>
		<h2>Software bill of materials (SBOM)</h2>
		<p class="ayuda">
			What is inside each image installed on this node, in CycloneDX. Each file is read from the
			registry and checked against the publisher's signature before it is handed to you.
		</p>
		<ul class="lista">
			{#each data.sbom as i (i.id)}
				<li>
					<b>{i.nombre}</b>
					<small class="mono">{i.version ?? ''} · sha256:{i.huella}…</small>
					<a href="/settings/sbom/{i.id}" download>Download SBOM</a>
				</li>
			{/each}
		</ul>
	</section>
{/if}

<section class="panel bloque" id="politica-actualizacion" hidden={oculto('updates')}>
	<h2>Update policy</h2>
	<p class="ayuda">
		When a signed version that has reached this node is installed. The updater on this machine
		enforces it, so neither this console nor the Central can install a version earlier than the
		policy allows. Every change and every approval is recorded in the audit log.
	</p>
	<p>
		Now: <b
			>{data.politicaEfectiva.modo === 'manual'
				? 'an administrator approves each version'
				: 'versions install automatically'}</b
		>{#if data.politicaEfectiva.retardoHoras > 0}, no earlier than <b
				>{data.politicaEfectiva.retardoHoras} hours</b
			>
			after they are published{/if}{#each data.politicaEfectiva.grupos as grupo, i (i)}{i === 0
				? ', starting only'
				: ', and'}
			<b>{grupo.map(describirVentana).join(' or ')}</b>{/each}.
	</p>
	{#if sueloActivo(data.sueloPolitica)}
		<p class="ayuda suelo">
			<b>Set on this machine:</b>
			{data.sueloPolitica.modo === 'manual'
				? 'manual approval'
				: 'automatic'}{#if data.sueloPolitica.retardoHoras > 0},
				{data.sueloPolitica.retardoHoras} hours of minimum delay{/if}{#each data.sueloPolitica.ventanas ?? [] as v, i (i)},
				{describirVentana(v)}{/each}. It is in the node's <span class="mono">.env</span> file: this
			page can make the policy stricter, never more lenient.
			{#if data.sueloPolitica.ventanaIlegible}
				<b class="mal"
					>ACTUALIZACION_VENTANA cannot be read, so no version is installed until it is fixed.</b
				>
			{/if}
		</p>
	{/if}
	<form method="POST" action="?/politicaActualizacion" use:enhance={sinVaciar} class="politica">
		<fieldset>
			<legend>Installation</legend>
			<label class="opcion">
				<input
					type="radio"
					name="modo"
					value="automatica"
					checked={data.politica.modo === 'automatica'}
				/>
				<span><b>Automatic</b>: install as soon as the version arrives.</span>
			</label>
			<label class="opcion">
				<input type="radio" name="modo" value="manual" checked={data.politica.modo === 'manual'} />
				<span
					><b>Manual approval</b>: an administrator approves each version on this page before it is
					installed.</span
				>
			</label>
		</fieldset>
		<div class="plazo">
			<input
				id="retardo"
				name="retardo"
				type="number"
				inputmode="numeric"
				min="0"
				max="720"
				value={data.politica.retardoHoras}
			/>
			<label for="retardo">hours of minimum delay after a version is published (0 for none)</label>
		</div>
		<fieldset>
			<legend>Update window</legend>
			<label class="interruptor">
				<input type="checkbox" name="ventana" bind:checked={ventanaActiva} />
				<span><b>Start installations only inside a window</b></span>
			</label>
			{#if ventanaActiva}
				<div class="dias">
					{#each [1, 2, 3, 4, 5, 6, 7] as d (d)}
						<label>
							<input
								type="checkbox"
								name="dia"
								value={d}
								checked={ventanaGuardada ? ventanaGuardada.dias.includes(d) : d <= 5}
							/>
							{nombreDia(d).slice(0, 3)}
						</label>
					{/each}
				</div>
				<div class="horas">
					<label
						>From <input
							type="time"
							name="desde"
							value={ventanaGuardada?.desde ?? '02:00'}
						/></label
					>
					<label
						>to <input type="time" name="hasta" value={ventanaGuardada?.hasta ?? '05:00'} /></label
					>
					<label
						>time zone
						<input
							name="zona"
							list="zonas-horarias"
							autocomplete="off"
							spellcheck="false"
							value={ventanaGuardada ? ventanaGuardada.zona || 'UTC' : zonaNavegador}
						/>
					</label>
					<datalist id="zonas-horarias">
						{#each data.zonasHorarias as z (z)}<option value={z}></option>{/each}
					</datalist>
				</div>
				<p class="ayuda">
					If the end is earlier than the start, the window runs past midnight and the day is the one
					it starts on. The same start and end means 24 hours. An installation that starts inside
					the window is not interrupted when it closes.
				</p>
			{/if}
		</fieldset>
		<p class="ayuda">
			A version signed as an urgent security fix skips the delay, but still needs approval when
			approval is manual, and still waits for the window.
		</p>
		<div class="acciones">
			<button class="boton principal">Save</button>
			<button class="boton" name="preset" value="banca"
				>Use the banking profile (manual approval, 72 hours)</button
			>
		</div>
	</form>
	<h3 class="titulo-plantilla">Template</h3>
	<p class="ayuda">
		Apply the same policy on your other nodes: import this template in each console, or set it on
		the machine so that no console can lower it. To set it when installing, put these lines before
		the install command (<span class="mono">sudo env ACTUALIZACION_POLITICA=… bash …</span>); on a
		node already installed, add them to its <span class="mono">.env</span> file.
	</p>
	<pre class="mono plantilla">{lineasEnv(data.politica).join('\n')}</pre>
	<div class="acciones-plantilla">
		<button class="boton" type="button" onclick={descargarPlantilla}>Download the template</button>
		<form
			method="POST"
			action="?/importarPoliticaActualizacion"
			enctype="multipart/form-data"
			use:enhance={sinVaciar}
			class="importar"
		>
			<input type="file" name="plantilla" accept="application/json,.json" required />
			<button class="boton">Import a template</button>
		</form>
	</div>
</section>

<form class="panel bloque" method="POST" action="?/palabras" use:enhance hidden={oculto('events')}>
	<h2>Words that trigger an alert</h2>
	<p class="ayuda">
		If a password or username that was tried contains one of these words, the event becomes critical
		and is flagged as an alert. Only the exact word is matched (case and accents are ignored), with
		no variants: enter the one that truly identifies you, such as the company name. Minimum {data.minimoPalabra}
		letters. One per line.
	</p>
	<textarea name="palabras" rows="3" class="mono" spellcheck="false"
		>{form?.palabras ?? data.palabras.join('\n')}</textarea
	>
	<button class="boton">Save</button>
</form>

<form
	class="panel bloque"
	id="agentes-aprobados"
	method="POST"
	action="?/agentesAprobados"
	use:enhance
	hidden={oculto('events')}
>
	<h2>Approved AI agents</h2>
	<p class="ayuda">
		The AI agents your company uses, such as Claude Code or Codex. When an AI agent touches a decoy,
		its incident says whether it matches one of these, by what the agent said or showed about
		itself. It is still an incident: an approved agent should never touch a decoy either. At least {data.minimoAgenteAprobado}
		letters each. One per line.
	</p>
	<textarea name="agentes" rows="3" class="mono" spellcheck="false"
		>{form?.agentes ?? data.agentesAprobados.join('\n')}</textarea
	>
	<button class="boton">Save</button>
</form>

<form
	class="panel bloque"
	method="POST"
	action="?/conservacion"
	use:enhance
	hidden={oculto('events')}
>
	<h2>How long events are kept</h2>
	<p class="ayuda">
		Events and quarantined items older than this period are deleted automatically every hour and
		cannot be recovered. You are responsible for this data: set the period your privacy policy
		requires. Between {data.conservacion.minimo} and {data.conservacion.maximo} days; 365 is one year.
		The console audit logs are kept for one year, or for this period if it is longer.
	</p>
	{#if data.ahora < Date.parse(data.conservacion.aPartirDe)}
		<p class="ayuda">
			Deletions start on <b>{fechaCorta(data.conservacion.aPartirDe)}</b>: nothing is deleted until
			then, so you have time to change the period.
		</p>
	{/if}
	<div class="plazo">
		<input
			id="dias"
			name="dias"
			type="number"
			inputmode="numeric"
			min={data.conservacion.minimo}
			max={data.conservacion.maximo}
			value={form?.dias ?? data.conservacion.dias}
		/>
		<label for="dias">days</label>
	</div>
	<button class="boton">Save</button>
</form>

<form
	class="panel bloque"
	method="POST"
	action="?/conservacionCredenciales"
	use:enhance
	hidden={oculto('events')}
>
	<h2>How long captured credentials are kept</h2>
	<p class="ayuda">
		Passwords, hashes and tokens typed into the decoys can be real secrets of your company. They are
		stored encrypted and kept in full for this period, so that you can reveal them. After it, only
		the masked value (<span class="mono">P*****d1</span>) is kept: the event stays, and
		<b>Captured passwords</b> still groups them, but they can no longer be revealed. Never longer
		than the events themselves. Between {data.conservacionCredenciales.minimo} and
		{data.conservacionCredenciales.maximo} days.
	</p>
	{#if data.ahora < Date.parse(data.conservacionCredenciales.aPartirDe)}
		<p class="ayuda">
			This starts on <b>{fechaCorta(data.conservacionCredenciales.aPartirDe)}</b>: nothing is
			removed until then, so you have time to change the period.
		</p>
	{/if}
	<div class="plazo">
		<input
			id="diasCredenciales"
			name="diasCredenciales"
			type="number"
			inputmode="numeric"
			min={data.conservacionCredenciales.minimo}
			max={data.conservacionCredenciales.maximo}
			value={form?.diasCredenciales ?? data.conservacionCredenciales.dias}
		/>
		<label for="diasCredenciales">days</label>
	</div>
	<button class="boton">Save</button>
</form>

<section class="panel bloque" hidden={oculto('events')}>
	<h2>Event storage</h2>
	<p class="ayuda">
		How much space events take and how fast they grow. With the period above they do not grow
		forever: the oldest are deleted automatically, so the size levels off.
	</p>
	<dl class="espacio">
		<div>
			<dt>Events stored</dt>
			<dd>{miles(data.espacio.eventos)}</dd>
		</div>
		<div>
			<dt>Size</dt>
			<dd>
				{tam(data.espacio.eventosBytes)}
				<span class="sub">of {tam(data.espacio.baseBytes)} in total</span>
			</dd>
		</div>
		<div>
			<dt>Last month</dt>
			<dd>
				{miles(data.espacio.eventosMes)}
				<span class="sub">(~{miles(Math.round(data.estimacion.ritmoDia))}/day)</span>
			</dd>
		</div>
		{#if data.espacio.masViejo}
			<div>
				<dt>Oldest</dt>
				<dd>{haceCuanto(data.espacio.masViejo, data.ahora)}</dd>
			</div>
		{/if}
	</dl>
	{#if data.estimacion.fiable && data.estimacion.bytesPorEvento > 0}
		<p class="ayuda">
			At this rate, with a <b>{data.conservacion.dias}-day</b> period the database levels off at
			around <b>{tam(data.estimacion.bytesEnPlazo)}</b> (~{miles(data.estimacion.eventosEnPlazo)} events).
			It stops growing.
		</p>
	{:else}
		<p class="ayuda">There are too few events yet to estimate the size for this period.</p>
	{/if}
	<form
		method="POST"
		action="?/purgarEventos"
		use:enhance
		onsubmit={(e) => {
			if (
				!confirm(
					`Delete events older than ${data.conservacion.dias} days now? They cannot be recovered.`
				)
			)
				e.preventDefault();
		}}
	>
		<button class="boton">Purge now</button>
	</form>
	<p class="ayuda">
		"Purge now" applies the period immediately, without waiting for the hourly automatic deletion.
	</p>
</section>

{#if data.loginLocal}
	<section class="panel bloque" hidden={oculto('access')}>
		<h2>Local users</h2>
		<p class="ayuda">
			This node supports signing in with a username and password stored on the node itself. From
			here you add users, assign their roles, reset their passwords or remove them.
		</p>
		<a class="boton" href="/users">Manage users</a>
	</section>
{/if}

{#if data.segundoFactor}
	<section class="panel bloque" id="segundo-factor" hidden={oculto('access')}>
		<h2>Two-factor authentication</h2>
		<p class="ayuda">
			For local users: after the password, a passkey or a code from an authenticator app. Each user
			also gets ten single-use recovery codes. The emergency sign-in does not ask for it.
		</p>
		{#if data.segundoFactor.exigir}
			<p class="bien">Required.</p>
		{:else}
			<p class="mal">
				Optional: users without it sign in with their password alone{#if data.segundoFactor.por}
					(turned off by {data.segundoFactor.por}{#if data.segundoFactor.cuando}
						on {fechaCorta(data.segundoFactor.cuando)}{/if}){/if}.
			</p>
		{/if}
		{#if data.segundoFactor.sinFactor.length}
			<p class="ayuda">
				{data.segundoFactor.sinFactor.length === 1
					? 'One user has'
					: `${data.segundoFactor.sinFactor.length} users have`}
				not set it up yet{#if data.segundoFactor.exigir}; they will on their next sign-in{/if}:
				{data.segundoFactor.sinFactor.join(', ')}.
			</p>
		{/if}
		<form method="POST" action="?/segundoFactor" use:enhance>
			<input type="hidden" name="exigir" value={data.segundoFactor.exigir ? 'no' : 'si'} />
			<button class="boton {data.segundoFactor.exigir ? 'peligro' : ''}"
				>{data.segundoFactor.exigir ? 'Make it optional' : 'Require it'}</button
			>
		</form>
	</section>
{/if}

<div hidden={oculto('access')}>
	<EntraPropio {...data.entra} error={form?.entraError} valores={form?.entraValores} />
	<OidcPropio
		estado={data.oidc.estado}
		roles={data.oidc.roles}
		retorno={data.oidc.retorno}
		error={form?.oidcError}
		valores={form?.oidcValores}
	/>
	{#if data.entra.b2b === 'activo'}
		<MigrarEntra propio={data.entra.propio} equipo={data.equipoB2B} error={form?.migrarError} />
	{/if}
</div>

<section class="panel bloque" hidden={oculto('recovery')}>
	<h2>Emergency code</h2>
	<p class="ayuda">
		To sign in as an administrator if everything else is lost (password, email, Microsoft). It is
		used at <a href="/emergency">/emergency</a>, works once and is replaced by a new one when used.
		Store it away from this machine.
	</p>
	{#if form?.codigoEmergencia}
		<p class="codigo-nuevo" role="status">
			New code (the previous one is no longer valid). Copy it now: it will not be shown again.
			<code>{form.codigoEmergencia}</code>
		</p>
	{:else if data.codigoEmergencia}
		<p>
			Created by {data.codigoEmergencia.por} on
			{fechaCorta(data.codigoEmergencia.creado)}.
		</p>
	{:else}
		<p class="mal">This node has no emergency code.</p>
	{/if}
	<form
		method="POST"
		action="?/codigoEmergencia"
		use:enhance
		onsubmit={(e) => {
			if (data.codigoEmergencia && !confirm('The code you have saved will stop working. Continue?'))
				e.preventDefault();
		}}
	>
		<button class="boton"
			>{data.codigoEmergencia ? 'Replace it with a new one' : 'Create one'}</button
		>
	</form>
</section>

{#if data.gestionado}
	<section class="panel bloque" id="recuperacion-panel" hidden={oculto('recovery')}>
		<h2>Password recovery from Central</h2>
		<p class="ayuda">
			If you allow it, {data.operador} can send a recovery code for a local user from Central to your
			contact email. Leave it off unless you need it: if Central were compromised, it could be used to
			reset administrator passwords.
		</p>
		<form method="POST" action="?/recuperacionPanel" use:enhance>
			<input type="hidden" name="activa" value={data.recuperacionPanel ? 'no' : 'si'} />
			<p>{data.recuperacionPanel ? 'Allowed.' : 'Not allowed.'}</p>
			<button class="boton">{data.recuperacionPanel ? 'Do not allow it' : 'Allow it'}</button>
		</form>
	</section>
{/if}

<section class="panel bloque" hidden={oculto('recovery')}>
	<h2>Emergency keys</h2>
	<p class="ayuda">
		Another way to sign in as an administrator if everything else fails: a FIDO2 key. Have at least
		two and keep them in separate places.
	</p>
	{#if sinLlavePorIp(page.url.hostname)}<p class="mal">{sinLlavePorIp(page.url.hostname)}</p>{/if}
	{#if data.llaves.length === 0}
		<p>None registered.</p>
	{:else}
		<ul class="llaves">
			{#each data.llaves as l (l.id)}
				<li>
					<b>{l.nombre}</b>
					<small>
						registered by {l.registradaPor} on {fechaCorta(l.creada)}
						{#if l.ultimoUso}· last used {haceCuanto(l.ultimoUso, data.ahora)}{/if}
					</small>
					<form method="POST" action="?/retirarLlave" use:enhance>
						<input type="hidden" name="id" value={l.id} />
						<button class="boton peligro">Remove</button>
					</form>
				</li>
			{/each}
		</ul>
	{/if}
	<a class="boton" href="/emergency/enroll">Register a key</a>
</section>

<div hidden={oculto('recovery')}>
	<SoporteAcceso
		soporte={data.soporte}
		operador={data.operador}
		modo={data.accesoModo}
		clientId={data.entra.propio?.activo ? data.entra.propio.clientId : null}
		consola={data.entra.retorno.replace(/\/auth\/callback$/, '/')}
		porCaducar={data.soportePorCaducar}
		postura={data.soportePostura}
		plazos={data.soportePlazos}
	/>
</div>

<section class="panel bloque" hidden={oculto('integrations')}>
	<h2>Event webhook</h2>
	<p>
		Sends every new event as-is (JSON) to a URL you own, so you can forward it to NATS, your SIEM or
		whatever you use. It is basic and <em>best-effort</em>: reliability is up to you. Plain
		<code>http://</code> is only allowed to private addresses on your network. (Managed, reliable alerts
		such as email, Teams and Sentinel are part of Sugardaddy Cloud.)
	</p>
	<form method="POST" action="?/webhook" use:enhance={sinVaciar}>
		<label for="wh-url">URL</label>
		<input
			id="wh-url"
			name="url"
			class="mono"
			value={data.webhook.url ?? ''}
			placeholder="https://your-endpoint.example/events"
		/>
		<label for="wh-secreto">
			Signing secret (optional){#if data.webhook.secretoPuesto}
				— <em
					>one is set{data.webhook.secretoFinal ? ` (ends in ${data.webhook.secretoFinal})` : ''};
					leave empty to keep it</em
				>{/if}
		</label>
		<input
			id="wh-secreto"
			name="secreto"
			class="mono"
			type="password"
			autocomplete="off"
			placeholder={data.webhook.secretoPuesto
				? '(unchanged)'
				: 'HMAC-SHA256 signature in the X-Sugardaddy-Firma header'}
		/>
		<label>
			<input type="checkbox" name="activo" checked={data.webhook.activo} />
			Active
		</label>
		{#if data.webhook.fallo}
			<p class="error">
				The last delivery failed ({fechaHora(data.webhook.fallo.cuando)}): {data.webhook.fallo
					.detalle}. Events wait and are retried.
			</p>
		{/if}
		<button class="boton principal" type="submit">Save</button>
	</form>
</section>

<section class="panel bloque" id="central" hidden={oculto('central')}>
	<h2>{data.operador} Central</h2>

	{#if !c && data.antesCloud}
		<p class="ayuda">
			This node left Sugardaddy Cloud on {fechaHora(data.antesCloud.cuando)}, after customer
			<span class="mono">{data.antesCloud.cliente}</span> was offboarded from
			<span class="mono">{data.antesCloud.panel}</span>. It now follows the free Community edition
			and installs its signed security updates automatically, without registration. To use
			Sugardaddy Cloud again, the node needs a new enrollment.
		</p>
	{/if}
	{#if !c}
		<p class="ayuda">
			This node works standalone. If you enroll it, it will send a heartbeat every minute with its
			version and its figures (never events or secrets, and your incidents only if you choose to
			share them) and will receive updates signed by {data.operador}. Ask {data.operador} for an enrollment
			code.
		</p>
		<form method="POST" action="?/alta" use:enhance>
			<label for="panel">Central address</label>
			<input
				id="panel"
				name="panel"
				class="mono"
				required
				placeholder="https://central.sugardaddy…"
				value={form?.panel ?? ''}
			/>
			<label for="codigo">Enrollment code</label>
			<input id="codigo" name="codigo" class="mono" required autocomplete="off" />
			<button class="boton principal">Enroll</button>
		</form>
	{:else}
		<dl>
			<dt>Status</dt>
			<dd>
				{#if c.cortado}
					<b class="mal">Cut by this customer</b>
				{:else if data.baja}
					<b class="mal">Offboarded</b>
					<span
						>since {fechaHora(data.baja.baja)}; moves to the Community edition from {fechaHora(
							data.baja.pasa
						)} unless the offboarding is undone</span
					>
				{:else if c.error}
					<b class="mal">Offline</b> <span class="mono">{c.error}</span>
				{:else}
					<b class="bien">Connected</b>
				{/if}
			</dd>
			<dt>Central</dt>
			<dd class="mono">{c.panel}</dd>
			<dt>Node · customer</dt>
			<dd class="mono">{c.nodo} · {c.cliente}</dd>
			<dt>Last contact</dt>
			<dd>{c.ultimoContacto ? haceCuanto(c.ultimoContacto, data.ahora) : 'never'}</dd>
			<dt>Central fingerprint</dt>
			<dd
				class="mono"
				title="Pinned at enrollment. A state signed with a different key is rejected. Only a version signed by SeguridadSI can add or replace Central keys."
			>
				{c.huellaPanel}
				{#each c.huellasPanel.filter((h) => h !== c.huellaPanel) as h (h)}
					· {h}
				{/each}
			</dd>
			<dt>This node's fingerprint</dt>
			<dd class="mono">{c.huellaNodo}</dd>
			{#if data.licenciaCloud}
				{@const l = data.licenciaCloud}
				<dt>Cloud license</dt>
				<dd>
					{#if !l.funciona}
						<b class="mal">Expired on {fechaLarga(l.caduca)}</b>. Paid decoys stopped on {fechaLarga(
							l.funcionaHasta
						)}.
					{:else if l.caducada}
						<b class="aviso">Expired on {fechaLarga(l.caduca)}</b>: paid decoys cannot be deployed
						or changed. Decoys keep running until {fechaLarga(l.funcionaHasta)}.
					{:else}
						Valid until {fechaLarga(l.caduca)} for deploying and changing paid decoys. Decoys keep running
						until {fechaLarga(l.funcionaHasta)}.
					{/if}
				</dd>
			{/if}
			{#if c.estado}
				<dt>Configuration</dt>
				<dd>
					{#if !data.configuracion}
						the one from the installation (it will update with the next version)
					{:else if data.configuracion.estado === 'aplicada'}
						the signed one from <span class="mono">{data.configuracion.version}</span>, applied
					{:else if data.configuracion.estado === 'aplicando'}
						<b class="aviso">applying the one from {data.configuracion.version}</b>
					{:else}
						<b class="mal"
							>the one from {data.configuracion.version} was not healthy and the previous one was restored</b
						>
						{#if data.configuracion.detalle}<span class="mono">{data.configuracion.detalle}</span
							>{/if}
					{/if}
					{#if data.relevo}
						<br /><b class="aviso"
							>sensor {data.relevo.sensor} has been switching {data.relevo.remoto
								? 'its machine'
								: 'the node'} to the signed configuration since {horaCorta(data.relevo.desde)}; {data
								.relevo.remoto
								? 'that sensor'
								: 'the node'} receives no new versions until it finishes (30 minutes at most)</b
						>
					{/if}
				</dd>
				<dt>Ring</dt>
				<dd>{c.estado.anillo}</dd>
			{/if}
		</dl>

		<div class="acciones">
			{#if c.cortado}
				<form method="POST" action="?/reanudar" use:enhance>
					<button class="boton principal">Resume the channel</button>
				</form>
			{:else}
				<form method="POST" action="?/latir" use:enhance>
					<button class="boton">Send heartbeat now</button>
				</form>
				<form method="POST" action="?/cortar" use:enhance>
					<button class="boton peligro">Cut the channel with {data.operador}</button>
				</form>
			{/if}
		</div>
		<p class="ayuda">
			Cutting the channel switches nothing off: honeypots keep detecting and responses keep working
			here. It only stops information reaching Central and stops accepting what it sends. It also
			closes support access and deletes your incidents from Central, if you were sharing them.
		</p>
	{/if}
</section>

{#if data.claveSello}
	<section class="panel bloque" id="clave-balizas" hidden={oculto('central')}>
		<h2>Beacon key</h2>
		<p class="ayuda">
			Decoy files and URLs that call back through the relay seal what they report with this key, so
			only this node can read it, not {data.operador}. Its private half never leaves this machine.
			Rotate it if you think it may have been exposed: new decoys use the new key, and the previous
			ones are kept so decoys already placed keep working.
		</p>
		<p>
			Created on {fechaCorta(data.claveSello.creada)}.
			{#if data.claveSello.viejas}
				{data.claveSello.viejas === 1
					? '1 previous key kept for decoys already placed.'
					: `${data.claveSello.viejas} previous keys kept for decoys already placed.`}
			{/if}
		</p>
		<form
			method="POST"
			action="?/rotarClaveSello"
			use:enhance
			onsubmit={(e) => {
				if (!confirm('Decoys created from now on will use a new key. Continue?'))
					e.preventDefault();
			}}
		>
			<button class="boton">Rotate the key</button>
		</form>
	</section>
{/if}

{#if data.estadisticas}
	{@const est = data.estadisticas}
	<section class="panel bloque" id="usage-statistics" hidden={oculto('usage')}>
		<h2>Usage statistics</h2>
		<p class="ayuda">
			To learn how Sugardaddy Community is used, once a day this node sends SeguridadSI an anonymous
			summary: a random identifier created for this installation (it is not derived from anything of
			your company), the version and edition, and the date on which it reached each setup step:
			installed, first honeypot, free registration, a second sensor and a first integration. It
			never sends names, domains, addresses, events or attack counts, and Central does not keep the
			address it comes from. If the node has no internet access, nothing happens.
		</p>
		{#if est.apagadoEnEnv}
			<p>
				<b>Off.</b> They are turned off in the <code>.env</code> file of this node (<code
					>ESTADISTICAS_USO=no</code
				>); remove that line and restart the node to choose here.
			</p>
		{:else}
			<form method="POST" action="?/estadisticas" use:enhance={sinVaciar}>
				<label class="interruptor">
					<input type="checkbox" name="activo" checked={est.activo} />
					<span>
						<b>Send anonymous usage statistics</b>
						<small
							>{#if est.enviado}Last sent {fechaHora(est.enviado)}.{:else}Not sent yet.{/if}</small
						>
					</span>
				</label>
				<button class="boton">Save</button>
			</form>
		{/if}
		<p class="ayuda">This is exactly what the next summary contains:</p>
		<pre class="mono plantilla">{JSON.stringify(est.aviso, null, 2)}</pre>
	</section>
{/if}

<section class="panel bloque" id="latido" hidden={oculto('central')}>
	<h2>What the heartbeat sends</h2>
	<p class="ayuda">
		The heartbeat never carries events, IP addresses, credentials or secrets. By default it also
		sends counts (sensors, decoys, events in the last 24 hours) and diagnostics, so {data.operador}
		can see a node or a decoy that has stopped without asking you.
		{#if !c}This node must be enrolled in Central (above) for this to take effect.{/if}
	</p>
	<form method="POST" action="?/latidoMinimo" use:enhance={sinVaciar}>
		<label class="interruptor">
			<input type="checkbox" name="minimo" checked={data.latidoMinimo} />
			<span>
				<b>Minimal heartbeat</b>
				<small
					>Only what licensing and updates need: version, update status, sharing and support
					choices. No counts, sign-in method, audit seal, isolation or network diagnostics.</small
				>
			</span>
		</label>
		<button class="boton">Save</button>
	</form>
</section>

<section class="panel bloque" hidden={oculto('central')}>
	<h2>Share with other customers</h2>
	<p class="ayuda">
		Shared intelligence through the {data.operador} Central: what attacks you alerts the others, and the
		other way around.
		{#if !c}This node must be enrolled in Central (above) for this to take effect.{/if}
	</p>
	<form method="POST" action="?/comparticion" use:enhance={sinVaciar}>
		<label class="interruptor">
			<input type="checkbox" name="compartir" checked={data.comparticion.compartir} />
			<span>
				<b>Share my indicators</b>
				<small
					>Public IPs with a complete session only. Never internal IPs, usernames or your name.</small
				>
			</span>
		</label>
		<label class="interruptor">
			<input type="checkbox" name="recibir" checked={data.comparticion.recibir} />
			<span>
				<b>Receive the global list</b>
				<small>Indicators seen by several customers or approved by {data.operador}.</small>
			</span>
		</label>
		<label class="interruptor">
			<input type="checkbox" name="detalle" checked={data.compartirDetalle} />
			<span>
				<b>Share full event detail with SeguridadSI</b>
				<small
					>Uploads each event with its content (paths, prompts, user agents); credentials are sent
					masked. Central only accepts it for sensors operated by SeguridadSI.</small
				>
			</span>
		</label>
		<button class="boton">Save</button>
	</form>
</section>

<style>
	.cabecera {
		margin-bottom: 18px;
	}

	h1 {
		font-size: clamp(24px, 5vw, 32px);
		font-weight: 700;
		margin-top: 3px;
	}

	.mensaje,
	.error {
		padding: 11px 16px;
		border-radius: var(--r);
		margin: 0 0 16px;
	}

	.mensaje {
		background: var(--accent-soft);
	}

	.error {
		color: var(--crit);
		background: color-mix(in oklab, var(--crit) 12%, var(--surface));
	}

	.bloque[hidden] {
		display: none;
	}

	.bloque {
		margin-bottom: 16px;
		padding: 18px 20px 20px;
		max-width: 760px;
	}

	.bloque h2 {
		font-size: 16px;
		font-weight: 600;
	}

	.fila-registro {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 12px;
	}

	.codigo-registro {
		display: grid;
		gap: 10px;
		justify-items: start;
	}

	.codigo-registro label,
	.codigo-registro textarea {
		width: 100%;
	}

	.codigo-registro input[name='codigo'] {
		display: block;
		max-width: 16ch;
		margin-top: 6px;
		letter-spacing: 0.08em;
	}

	.tarjeta-correo {
		margin-top: 1.25rem;
		padding-top: 1rem;
		border-top: 1px solid var(--line);
	}
	.tarjeta-correo h3 {
		margin: 0 0 0.5rem;
		font-size: 1rem;
	}
	.codigo-web {
		margin-top: 1rem;
	}
	.codigo-web summary {
		cursor: pointer;
	}
	.codigo-registro .casilla {
		display: flex;
		gap: 10px;
		align-items: flex-start;
	}

	.codigo-registro .casilla input {
		margin: 3px 0 0;
		flex: none;
	}

	.interruptor {
		display: flex;
		gap: 10px;
		align-items: flex-start;
		margin: 14px 0;
		font-weight: 400;
		color: var(--ink);
	}

	.interruptor input {
		width: auto;
		margin-top: 3px;
		accent-color: var(--link);
	}

	.interruptor span {
		display: flex;
		flex-direction: column;
		gap: 2px;
	}

	.interruptor b {
		font-size: 13.5px;
	}

	.interruptor small {
		font-size: 12px;
		color: var(--ink-3);
	}

	.version-actual {
		font-size: 14px;
	}

	.fin-soporte {
		margin-top: -0.25rem;
		font-size: 13px;
		color: var(--ink-3);
	}

	.aprobar-version {
		margin: 0.75rem 0;
		padding: 0.75rem 1rem;
		border-left: 3px solid var(--warn);
	}
	.politica .dias,
	.politica .horas {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem 1rem;
		margin: 0.5rem 0;
	}
	.politica .horas input[name='zona'] {
		width: 14rem;
	}
	.titulo-plantilla {
		margin-top: 2rem;
	}
	.plantilla {
		white-space: pre-wrap;
		word-break: break-all;
	}
	.acciones-plantilla,
	.importar {
		display: flex;
		flex-wrap: wrap;
		gap: 0.75rem;
		align-items: center;
	}
	.importar input[type='file'] {
		max-width: 22rem;
	}
	.politica fieldset {
		border: 0;
		padding: 0;
		margin: 0 0 0.75rem;
	}
	.politica .opcion {
		display: flex;
		gap: 0.5rem;
		align-items: baseline;
		margin: 0.25rem 0;
	}
	.politica .acciones {
		display: flex;
		flex-wrap: wrap;
		gap: 0.5rem;
	}
	#actualizaciones h3 {
		margin: 18px 0 4px;
		font-size: 14px;
	}

	.ayuda {
		color: var(--ink-3);
		font-size: 13px;
		margin: 8px 0 4px;
	}

	.bloque form .boton {
		margin-top: 16px;
	}

	.espacio {
		margin: 4px 0 6px;
		/* Una fila por dato. Explícito porque los dl heredan 2 columnas del estilo global. */
		display: grid;
		grid-template-columns: 1fr;
		gap: 0;
	}

	.espacio div {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: 16px;
		font-size: 14px;
		padding: 8px 0;
		border-bottom: 1px solid var(--line);
	}

	.espacio dt {
		color: var(--ink-3);
		margin: 0;
		white-space: nowrap;
	}

	.espacio dd {
		margin: 0;
		font-weight: 600;
		text-align: right;
	}

	.espacio dd .sub {
		white-space: nowrap;
	}

	.sub {
		color: var(--ink-3);
		font-weight: 400;
		font-size: 12.5px;
	}

	.plazo {
		display: flex;
		align-items: center;
		gap: 8px;
		margin: 12px 0;
	}

	.plazo input {
		width: 8em;
	}

	.codigo-nuevo code {
		display: block;
		width: fit-content;
		margin-top: 8px;
		padding: 10px 14px;
		font-size: 16px;
		letter-spacing: 0.06em;
		background: var(--surface-2);
		border: 1px solid var(--line);
		border-radius: var(--r-sm);
		user-select: all;
	}

	.llaves {
		list-style: none;
		margin: 10px 0 14px;
		padding: 0;
	}

	.llaves li {
		display: grid;
		grid-template-columns: auto 1fr auto;
		gap: 12px;
		align-items: center;
		padding: 8px 0;
		border-bottom: 1px solid var(--line);
		font-size: 13.5px;
	}

	.llaves small {
		color: var(--ink-3);
	}

	dl {
		display: grid;
		grid-template-columns: 160px 1fr;
		gap: 8px 16px;
		margin: 14px 0 0;
		font-size: 13.5px;
	}

	dt {
		color: var(--ink-3);
	}

	dd {
		margin: 0;
		word-break: break-all;
	}

	.bien {
		color: var(--ok);
	}

	.mal {
		color: var(--crit);
	}

	.aviso {
		color: var(--warn);
	}

	.acciones {
		display: flex;
		gap: 10px;
		flex-wrap: wrap;
		margin-top: 18px;
	}

	.banca {
		list-style: none;
		margin: 12px 0 0;
		padding: 0;
		display: grid;
		gap: 8px;
		font-size: 13.5px;
	}

	.estado-banca {
		display: inline-block;
		min-width: 34px;
		font-weight: 600;
		font-size: 12px;
		text-transform: uppercase;
	}

	textarea {
		width: 100%;
		resize: vertical;
		margin-bottom: 10px;
	}

	form.dominio {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		margin: 8px 0;
	}

	form.dominio input {
		flex: 0 1 280px;
	}

	ul.cambios {
		margin: 6px 0 10px;
		padding-left: 18px;
		font-size: 13px;
		line-height: 1.6;
	}
</style>

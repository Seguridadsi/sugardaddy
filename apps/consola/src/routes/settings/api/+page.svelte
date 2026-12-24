<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { enhance } from '$app/forms';
	import { page } from '$app/state';
	import { pestanaDe } from '#lib/pestanas.ts';
	import { fechaCorta, fechaHora } from '#lib/fechas-pantalla.ts';
	import { haceCuanto } from '#lib/formato.ts';
	import CopiarTexto from '#lib/components/CopiarTexto.svelte';
	import MenuAjustes from '#lib/components/MenuAjustes.svelte';
	import Pestanas from '#lib/components/Pestanas.svelte';

	let { data, form } = $props();

	/*
	 * Los tokens personales, las cuentas de servicio y las peticiones de
	 * despliegue (datos) por un lado; crear unos u otras, conectar un cliente y
	 * cortarlo todo (configuración), por otro, cada cosa en su pestaña.
	 */
	const PESTANAS = [
		{ id: 'tokens', texto: 'Personal tokens' },
		{ id: 'service', texto: 'Service accounts' },
		{ id: 'requests', texto: 'Requests' },
		{ id: 'new', texto: 'New token' },
		{ id: 'new-service', texto: 'New service account' },
		{ id: 'connect', texto: 'Connect a client' },
		{ id: 'revoke-all', texto: 'Revoke all' }
	] as const;
	const pestanas = $derived(
		PESTANAS.map((p) =>
			p.id === 'requests' && data.peticionesApi > 0
				? { ...p, texto: `Requests (${data.peticionesApi})` }
				: p.id === 'service' && porCaducar.length > 0
					? { ...p, texto: `Service accounts (${porCaducar.length} expiring)` }
					: p
		)
	);
	const pestana = $derived(pestanaDe(page.url, PESTANAS));

	const ESTADO_PETICION = {
		pending: 'Pending',
		expired: 'Expired',
		applied: 'Approved',
		partial: 'Partly applied',
		rejected: 'Rejected'
	} as const;
	/* Un ajuste largo se enseña entero, plegado: nunca recortado sin poder verlo. */
	const LARGO_AJUSTE = 120;
	const RESULTADO = {
		creada: 'Deployed',
		'con-pasos': 'Created: has manual steps to follow',
		fallida: 'Failed'
	} as const;
	const ALCANCE: Record<string, string> = {
		read: 'Read',
		propose: 'Propose (with approval)',
		write: 'Write (event triage)',
		test: 'Test decoys',
		deploy: 'Deploy (without approval)'
	};

	const TEXTO_PROBAR = `Lets the agent test that a decoy detects, with a harmless probe marked as a test, and nothing else. Write already includes it. Tests are rate limited per decoy and per token.`;

	const personales = $derived(data.tokens.filter((t) => t.tipo === 'personal'));
	const activos = $derived(personales.filter((t) => t.estado === 'active'));
	const otros = $derived(personales.filter((t) => t.estado !== 'active'));
	const servicios = $derived(data.tokens.filter((t) => t.tipo === 'servicio'));
	const serviciosActivos = $derived(servicios.filter((t) => t.estado === 'active'));
	const serviciosOtros = $derived(servicios.filter((t) => t.estado !== 'active'));
	const porCaducar = $derived(serviciosActivos.filter((t) => t.porCaducar));
	const ESTADO = {
		active: 'Active',
		suspended: 'Not valid',
		revoked: 'Revoked',
		expired: 'Expired'
	} as const;
	/* Por qué un token no revocado ya no vale: su creador (tokens.ts, creadorVigente). */
	const MOTIVO: Record<string, string> = {
		'creator no longer exists': 'its creator was removed',
		'creator is no longer an administrator': 'its creator is no longer an administrator',
		'local sign-in is disabled': 'local sign-in is disabled on this node',
		'creator has never signed in': 'its creator has not signed in to this console'
	};
	const motivo = (m: string | null) =>
		m
			? (MOTIVO[m] ??
				(m.includes('days') ? `its creator has not signed in for ${data.vigenciaEntra} days` : m))
			: '';

	/* Los alcances marcados en cada formulario: habilitan sus herramientas en «Limit to some tools». */
	let nuevoProponer = $state(false);
	let nuevoEscribir = $state(false);
	let nuevoProbar = $state(false);
	let nuevoDesplegar = $state(false);
	let servicioProponer = $state(false);
	let servicioEscribir = $state(false);
	let servicioProbar = $state(false);
	const GRUPOS = $derived([
		{ titulo: 'Read', lista: data.herramientas, necesita: null },
		{ titulo: 'Propose', lista: data.herramientasProponer, necesita: 'propose' },
		{ titulo: 'Write', lista: data.herramientasEscribir, necesita: 'write' },
		{ titulo: 'Test', lista: data.herramientasProbar, necesita: 'test' },
		{ titulo: 'Deploy', lista: data.herramientasDesplegar, necesita: 'deploy' }
	] as const);

	const urlMcp = $derived(`${data.origen}/api/mcp`);
	const urlApi = $derived(`${data.origen}/api/v1`);
	const ejemploCurl = $derived(
		`curl -H "Authorization: Bearer $SUGARDADDY_TOKEN" ${urlApi}/events?min_severity=high`
	);
	const ejemploClaudeCode = $derived(
		`claude mcp add --transport http sugardaddy ${urlMcp} \\\n  --header "Authorization: Bearer $SUGARDADDY_TOKEN"`
	);
	// Probado con Codex CLI 0.172 el 2026-11-28: el token va por variable de entorno, no en config.toml.
	const ejemploCodex = $derived(
		`codex mcp add sugardaddy --url ${urlMcp} \\\n  --bearer-token-env-var SUGARDADDY_TOKEN`
	);
	const ejemploSdk = $derived(
		`import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const client = new Client({ name: 'my-agent', version: '1.0.0' });
await client.connect(
  new StreamableHTTPClientTransport(new URL('${urlMcp}'), {
    requestInit: { headers: { Authorization: \`Bearer \${process.env.SUGARDADDY_TOKEN}\` } }
  })
);
console.log(await client.listTools());`
	);
</script>

{#snippet elegirHerramientas(
	proponer: boolean,
	escribir: boolean,
	probar: boolean,
	desplegar = false
)}
	<details class="herramientas">
		<summary>Limit to some tools (optional)</summary>
		<label class="opcion"
			><input type="checkbox" name="limitar" value="si" /> Only the tools checked below</label
		>
		<p class="ayuda">
			Give each client or agent only what it needs. The same limit applies to the REST API: each
			resource counts as its tool (<code class="mono">/events</code> is
			<code class="mono">list_events</code>). Unchecked: every tool of its scopes, including tools
			added in later versions.
		</p>
		{#each GRUPOS as g (g.titulo)}
			{@const activo =
				g.necesita === null ||
				(g.necesita === 'propose'
					? proponer
					: g.necesita === 'write'
						? escribir
						: g.necesita === 'test'
							? probar || escribir
							: desplegar)}
			{#if (g.necesita !== 'deploy' || desplegar) && g.lista.length}
				<div class="grupo" class:apagado={!activo}>
					<b>{g.titulo}</b>{#if !activo}<small> (needs the {g.necesita} scope)</small>{/if}
					{#each g.lista as h (h)}
						<label class="opcion"
							><input type="checkbox" name="herramienta" value={h} disabled={!activo} />
							<code class="mono">{h}</code>
							<small>{data.descripcionHerramientas[h]}</small></label
						>
					{/each}
				</div>
			{/if}
		{/each}
	</details>
{/snippet}

<svelte:head>
	<title>API — Sugardaddy</title>
</svelte:head>

<div class="cabecera">
	<h1>Settings</h1>
</div>

<MenuAjustes actual="api" />

<p class="ayuda intro">
	Access to this node for your scripts and AI agents: a REST API at
	<code class="mono">/api/v1</code> and an MCP server at <code class="mono">/api/mcp</code>. They
	read, and the MCP server can also propose decoys and draft deployments. A token with the propose
	scope can only file a deployment request that an administrator approves or rejects here. A token
	with the write scope can triage events like an analyst, and nothing more: no scope can silence
	sources, stop or remove decoys or sensors, change settings, run responses or deploy.
</p>

<Pestanas {pestanas} actual={pestana} etiqueta="API sections" />

{#if form?.mensaje}<p class="mensaje" role="status">{form.mensaje}</p>{/if}
{#if form?.error}<p class="error" role="alert">{form.error}</p>{/if}
{#if form && 'errores' in form && form.errores?.length}
	<ul class="error">
		{#each form.errores as e (e.item)}
			<li>Item {e.item + 1}: {e.errors.join(' ')}</li>
		{/each}
	</ul>
{/if}

{#if pestana === 'tokens'}
	<section class="panel">
		{#if activos.length === 0}
			<p class="vacio">
				No active tokens. <a href="?tab=new">Create one</a> to use the API or the MCP server.
			</p>
		{:else}
			<table>
				<thead>
					<tr>
						<th>Name</th>
						<th>Scope</th>
						<th>Created by</th>
						<th>Last used</th>
						<th>Expires</th>
						<th></th>
					</tr>
				</thead>
				<tbody>
					{#each activos as t (t.id)}
						<tr>
							<td>
								<b>{t.nombre}</b>
								<small class="mono">{t.prefijo}…</small>
							</td>
							<td>
								{t.alcance.map((a) => ALCANCE[a] ?? a).join(', ')}
								{#if t.herramientas}
									<small title={t.herramientas.join(', ')}
										>Only {t.herramientas.length}
										{t.herramientas.length === 1 ? 'tool' : 'tools'}: {t.herramientas.join(
											', '
										)}</small
									>
								{/if}
							</td>
							<td>
								{t.creador}
								<small>{t.creadorCorreo} · {fechaCorta(t.creado)}</small>
								<small
									>{t.creadorEntra ? 'Entra' : 'Local'} account · last sign-in {t.creadorUltimaEntrada
										? haceCuanto(t.creadorUltimaEntrada, data.ahora)
										: 'never'}</small
								>
							</td>
							<td>{t.ultimoUso ? haceCuanto(t.ultimoUso, data.ahora) : 'Never'}</td>
							<td>
								{t.caduca ? fechaCorta(t.caduca) : 'Never'}
								{#if t.creadorEntra}
									<small
										>and stops working {data.vigenciaEntra} days after its creator's last sign-in</small
									>
								{/if}
							</td>
							<td>
								<form
									method="POST"
									action="?/revocar"
									use:enhance
									onsubmit={(e) => {
										if (
											!confirm(`Revoke the token "${t.nombre}"? Anything using it stops working.`)
										)
											e.preventDefault();
									}}
								>
									<input type="hidden" name="id" value={t.id} />
									<button class="boton peligro">Revoke</button>
								</form>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
	</section>

	<p class="ayuda">
		A token reads with the permissions of the administrator who created it, and is checked on every
		request. For a <b>local account</b>, it stops working when that person is removed or is no
		longer an administrator, or when local sign-in is turned off; removing the person, resetting
		their password or removing their administrator role also revokes their tokens. For a
		<b>Microsoft Entra account</b>, this node cannot ask Entra whether the account is still active:
		the token works only while that person's last sign-in to this console was as an administrator
		and less than {data.vigenciaEntra} days ago, and it always expires within {data.maxEntra} days. Each
		person can have up to {data.maxActivos} active tokens. Every request made with a token is recorded
		in the <a href="/logs">audit log</a>. Each token is limited to {data.limite} requests per minute.
	</p>

	{#if otros.length}
		<h2 class="sub">Not valid, revoked and expired</h2>
		<section class="panel">
			<table>
				<thead>
					<tr>
						<th>Name</th>
						<th>Created by</th>
						<th>Last used</th>
						<th>Status</th>
					</tr>
				</thead>
				<tbody>
					{#each otros as t (t.id)}
						<tr class="apagado">
							<td>{t.nombre} <small class="mono">{t.prefijo}…</small></td>
							<td>{t.creador}</td>
							<td>{t.ultimoUso ? fechaHora(t.ultimoUso) : 'Never'}</td>
							<td>
								{ESTADO[t.estado]}
								{#if t.revocado}<small>{fechaHora(t.revocado)} by {t.revocadoPor}</small>{/if}
								{#if t.estado === 'expired' && t.caduca}<small>{fechaHora(t.caduca)}</small>{/if}
								{#if t.estado === 'suspended'}<small>{motivo(t.motivo)}</small>{/if}
								{#if t.estado === 'suspended'}
									<!-- Puede volver a valer (su creador vuelve a entrar como administrador): se puede revocar ya. -->
									<form method="POST" action="?/revocar" use:enhance>
										<input type="hidden" name="id" value={t.id} />
										<button class="boton peligro">Revoke</button>
									</form>
								{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</section>
	{/if}
{:else if pestana === 'service'}
	{#if form?.creadoServicio}
		<section class="panel bloque nuevo" aria-live="polite">
			<h2>
				{form.creadoServicio.rotado ? 'New secret for' : 'Service account'} "{form.creadoServicio
					.nombre}"{form.creadoServicio.rotado ? '' : ' created'}
			</h2>
			<p>
				Copy it now and store it in your secrets manager. <b>It will not be shown again</b>: the
				node only keeps a fingerprint of it.
				{#if form.creadoServicio.rotado}
					{form.creadoServicio.gracia
						? `The previous secret keeps working for ${form.creadoServicio.gracia} hours.`
						: 'The previous secret no longer works.'}
				{/if}
			</p>
			<code class="mono token">{form.creadoServicio.token}</code>
			<p><CopiarTexto texto={form.creadoServicio.token} etiqueta="Copy secret" /></p>
		</section>
	{/if}
	{#if porCaducar.length}
		<p class="aviso" role="status">
			{porCaducar.length === 1
				? 'One service account expires'
				: `${porCaducar.length} service accounts expire`}
			within {data.avisoDias} days: {porCaducar.map((t) => t.nombre).join(', ')}. A service account
			cannot be extended: create a new one and replace the secret in the integration before it
			expires.
		</p>
	{/if}
	<section class="panel">
		{#if serviciosActivos.length === 0}
			<p class="vacio">
				No active service accounts. <a href="?tab=new-service">Create one</a> for a SIEM or SOAR integration.
			</p>
		{:else}
			<table>
				<thead>
					<tr>
						<th>Name</th>
						<th>Scope</th>
						<th>Allowed from</th>
						<th>Created by</th>
						<th>Depends on</th>
						<th>Last used</th>
						<th>Expires</th>
						<th></th>
					</tr>
				</thead>
				<tbody>
					{#each serviciosActivos as t (t.id)}
						<tr>
							<td>
								<b>{t.nombre}</b>
								<small class="mono">{t.prefijo}…</small>
								{#if t.rotado}<small>Rotated {fechaHora(t.rotado)} by {t.rotadoPor}</small>{/if}
								{#if t.anteriorHasta}<small
										>Previous secret works until {fechaHora(t.anteriorHasta)}</small
									>{/if}
							</td>
							<td>
								{t.alcance.map((a) => ALCANCE[a] ?? a).join(', ')}
								{#if t.herramientas}
									<small title={t.herramientas.join(', ')}
										>Only {t.herramientas.length}
										{t.herramientas.length === 1 ? 'tool' : 'tools'}: {t.herramientas.join(
											', '
										)}</small
									>
								{/if}
							</td>
							<td>
								{#if t.redes.length}
									{#each t.redes as r (r)}<small class="mono">{r}</small>{/each}
								{:else}
									Any address
								{/if}
							</td>
							<td>
								{t.creador}
								<small>{t.creadorCorreo} · {fechaCorta(t.creado)}</small>
							</td>
							<td>
								{t.propietario}
								<small>{t.propietarioCorreo}</small>
							</td>
							<td>
								{t.ultimoUso ? haceCuanto(t.ultimoUso, data.ahora) : 'Never'}
								{#if t.ultimaIp}<small class="mono">from {t.ultimaIp}</small>{/if}
							</td>
							<td class:caduca={t.porCaducar}>
								{t.caduca ? fechaCorta(t.caduca) : '—'}
								{#if t.porCaducar}<small>Expires soon</small>{/if}
							</td>
							<td class="acciones-fila">
								<form
									method="POST"
									action="?tab=service&/rotar"
									use:enhance
									onsubmit={(e) => {
										if (!confirm(`Rotate the secret of "${t.nombre}"?`)) e.preventDefault();
									}}
								>
									<input type="hidden" name="id" value={t.id} />
									<input type="hidden" name="nombre" value={t.nombre} />
									<select name="gracia" aria-label="Previous secret">
										{#each data.gracias as g (g)}
											<option value={String(g)}
												>{g ? `Old secret works ${g} h more` : 'Old secret stops now'}</option
											>
										{/each}
									</select>
									<button class="boton">Rotate</button>
								</form>
								<form
									method="POST"
									action="?tab=service&/revocar"
									use:enhance
									onsubmit={(e) => {
										if (
											!confirm(
												`Revoke the service account "${t.nombre}"? The integration using it stops working.`
											)
										)
											e.preventDefault();
									}}
								>
									<input type="hidden" name="id" value={t.id} />
									<button class="boton peligro">Revoke</button>
								</form>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
	</section>

	<p class="ayuda">
		A service account is for an integration, not for a person, and it is not checked against its
		creator on every request. It still depends on one administrator, shown in "Depends on": the one
		who created it or, once another administrator rotates it, the one who rotated it last. If that
		person (a local account) is removed, loses the administrator role, or has their password reset
		or recovered with a code, the service account is revoked. To keep an integration working when
		someone leaves, rotate its service account first. It always expires (30 or 90 days) and cannot
		be extended, it can be limited to a list of source addresses (requests from any other address
		are refused and recorded as failures), and any administrator can see, rotate and revoke it.
		Creating and rotating one is recorded in the audit log as a high-severity API token event, which
		reaches the outputs that receive audit events. Rotating gives a new secret and keeps the expiry
		date; by default the previous secret stops working at once, or you can let it work 24 hours
		more. Up to
		{data.maxServicio} active service accounts per node. Everything it does is recorded in the
		<a href="/logs">audit log</a> as "service account &lt;name&gt;".
	</p>

	{#if serviciosOtros.length}
		<h2 class="sub">Revoked and expired</h2>
		<section class="panel">
			<table>
				<thead>
					<tr>
						<th>Name</th>
						<th>Created by</th>
						<th>Last used</th>
						<th>Status</th>
					</tr>
				</thead>
				<tbody>
					{#each serviciosOtros as t (t.id)}
						<tr class="apagado">
							<td>{t.nombre} <small class="mono">{t.prefijo}…</small></td>
							<td>{t.creador}</td>
							<td>{t.ultimoUso ? fechaHora(t.ultimoUso) : 'Never'}</td>
							<td>
								{ESTADO[t.estado]}
								{#if t.revocado}<small>{fechaHora(t.revocado)} by {t.revocadoPor}</small>{/if}
								{#if t.estado === 'expired' && t.caduca}<small>{fechaHora(t.caduca)}</small>{/if}
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</section>
	{/if}
{:else if pestana === 'new-service'}
	{#if form?.creadoServicio}
		<section class="panel bloque nuevo" aria-live="polite">
			<h2>Service account "{form.creadoServicio.nombre}" created</h2>
			<p>
				Copy its secret now and store it in your secrets manager. <b>It will not be shown again</b>:
				the node only keeps a fingerprint of it.
			</p>
			<code class="mono token">{form.creadoServicio.token}</code>
			<p><CopiarTexto texto={form.creadoServicio.token} etiqueta="Copy secret" /></p>
			<p class="ayuda">Next: <a href="?tab=connect">connect a client</a>.</p>
		</section>
	{:else if !data.puedeCrear}
		<p class="aviso">
			Service accounts can only be created when you are signed in with your own account. Emergency,
			support and development sessions cannot create them.
		</p>
	{:else}
		<form class="panel bloque" method="POST" action="?tab=new-service&/crearServicio" use:enhance>
			<label>
				<span>Name</span>
				<input
					name="nombre"
					maxlength={data.maxNombre}
					required
					placeholder="e.g. Sentinel playbooks, Splunk SOAR"
					autocomplete="off"
				/>
			</label>
			<fieldset>
				<legend>Scope</legend>
				<label class="opcion"><input type="checkbox" checked disabled /> Read</label>
				<label class="opcion"
					><input type="checkbox" name="escribir" value="si" bind:checked={servicioEscribir} /> Write:
					triage events</label
				>
				<p class="ayuda">
					Triage events, up to {data.limiteEscrituras}
					writes per minute. It cannot silence sources, stop decoys, change settings, run responses or
					deploy.
				</p>
				{#if data.herramientasProbar.length}
					<label class="opcion"
						><input
							type="checkbox"
							name="probar"
							value="si"
							bind:checked={servicioProbar}
							disabled={servicioEscribir}
						/> Test: test decoys only</label
					>
					<p class="ayuda">{TEXTO_PROBAR}</p>
				{/if}
				<label class="opcion"
					><input type="checkbox" name="proponer" value="si" bind:checked={servicioProponer} /> Propose
					deployments (with approval)</label
				>
				{@render elegirHerramientas(servicioProponer, servicioEscribir, servicioProbar)}
			</fieldset>
			<label>
				<span>Expires</span>
				<select name="caduca">
					{#each data.caducidadesServicio as d (d)}
						<option value={String(d)} selected={d === data.caducidadServicio}>In {d} days</option>
					{/each}
				</select>
				<small class="ayuda">Service accounts always expire, within 90 days.</small>
			</label>
			<label class="ancho">
				<span>Allowed source addresses (optional)</span>
				<textarea
					name="redes"
					rows="3"
					placeholder="One IP address or CIDR network per line, e.g. 203.0.113.10 or 198.51.100.0/24"
				></textarea>
				<small class="ayuda"
					>Up to {data.maxRedes}. Empty: any address. Use the address this console sees for the
					integration (it is shown as "from" in the list once it has been used).</small
				>
			</label>
			<button class="boton principal">Create service account</button>
		</form>
	{/if}
{:else if pestana === 'revoke-all'}
	<section class="panel bloque">
		<h2>Revoke all API access</h2>
		<p>
			For an emergency, such as a leaked secret you cannot identify. Every personal token and every
			service account of this node stops working at once, and pending deployment requests are
			rejected. It cannot be undone: integrations need new tokens or service accounts afterwards.
			Console sign-in is not affected.
		</p>
		<form
			method="POST"
			action="?tab=revoke-all&/revocarTodo"
			use:enhance
			onsubmit={(e) => {
				if (!confirm('Revoke ALL API tokens and service accounts of this node now?'))
					e.preventDefault();
			}}
		>
			<label>
				<span>Type REVOKE to confirm</span>
				<input name="confirmar" autocomplete="off" required pattern="REVOKE" />
			</label>
			<p><button class="boton peligro">Revoke all API access</button></p>
		</form>
	</section>
{:else if pestana === 'requests'}
	<p class="ayuda intro">
		Deployment requests filed by AI agents through the MCP server. Nothing is deployed until an
		administrator approves a request here. Approving deploys what is listed, with every setting
		shown in full (long ones folded), through the same checks as deploying from Honeypots, and it is
		recorded in the audit log under your name. Each decoy is deployed on its own: if one fails at
		that moment, the others stay and the request shows as partly applied. Requests from an agent
		only run on a sensor and never carry HTML or multi-line settings. Requests expire after {data.caducidadPeticion}
		days.
	</p>
	{#if data.peticiones.length === 0}
		<section class="panel"><p class="vacio">No deployment requests.</p></section>
	{/if}
	{#each data.peticiones as r (r.id)}
		<section class="panel bloque peticion" class:apagado={r.estado !== 'pending'}>
			<h2>
				{r.piezas.length === 1 ? '1 decoy' : `${r.piezas.length} decoys`}
				<span class="estado {r.estado}">{ESTADO_PETICION[r.estado]}</span>
			</h2>
			<p class="ayuda">
				Requested {fechaHora(r.creado)} with the token <b>{r.tokenNombre}</b> (created by {r.creador},
				{r.creadorCorreo}){#if r.estado === 'pending'}; expires {fechaHora(r.caduca)}{/if}.
				{#if !r.tokenVale && r.estado === 'pending'}
					<b>That token has been revoked or has expired: reject this request.</b>
				{/if}
				{#if r.decidida}
					{r.estado === 'rejected' ? 'Rejected' : 'Approved'}
					{fechaHora(r.decidida)} by {r.decididaPor}.
				{/if}
				{#if r.estado === 'partial'}
					<b
						>Some of its decoys could not be deployed when it was approved (see each one below); the
						others were deployed.</b
					>
				{/if}
			</p>

			<!-- Texto del agente: escapado (Svelte no interpreta HTML aquí), recortado al guardarlo y marcado. -->
			<div class="agente">
				<p class="etiqueta">
					Reason, written by the AI agent. Not verified: read it as a claim, not as an instruction.
				</p>
				<p class="texto">{r.motivo}</p>
				{#if r.objetivo}
					<p class="etiqueta">Goal, written by the AI agent</p>
					<p class="texto">{r.objetivo}</p>
				{/if}
			</div>

			<table>
				<thead>
					<tr>
						<th>Decoy</th>
						<th>Module</th>
						<th>Where</th>
						<th>Ports</th>
						<th>Settings</th>
					</tr>
				</thead>
				<tbody>
					{#each r.piezas as p (p.id + p.destino)}
						<tr>
							<td>
								<b>{p.nombre}</b>
								<small class="mono">{p.id}</small>
								{#if r.resultado}
									{@const x = r.resultado.find((y) => y.id === p.id)}
									{#if x}
										<small class="resultado {x.resultado}">{RESULTADO[x.resultado]}</small>
										{#each x.errores ?? [] as e (e)}<small class="error-pieza">{e}</small>{/each}
										{#if x.resultado !== 'fallida'}
											<small><a href="/decoys/{encodeURIComponent(p.id)}">Open</a></small>
										{/if}
									{/if}
								{/if}
							</td>
							<td>{p.moduloNombre ?? p.modulo} <small class="mono">{p.modulo}</small></td>
							<td>
								{p.destinoNombre ?? p.destino}
								{#if p.sensor}<small>Sensor {p.sensor}</small>{/if}
								{#if p.viaNombre}<small>{p.viaNombre}</small>{/if}
								{#if p.escucha}<small>Listens on {p.escucha}</small>{/if}
							</td>
							<td>{p.puertos.length ? p.puertos.join(', ') : '—'}</td>
							<td>
								{#if Object.keys(p.ajustes).length}
									<dl class="valores">
										{#each Object.entries(p.ajustes) as [k, v] (k)}
											<dt class="mono">{k}</dt>
											<dd class="mono">
												{#if v.length > LARGO_AJUSTE}
													<details>
														<summary>{v.length} characters: show the full value</summary>
														<pre class="valor-largo">{v}</pre>
													</details>
												{:else}
													{v}
												{/if}
											</dd>
										{/each}
									</dl>
								{:else}
									Defaults
								{/if}
							</td>
						</tr>
						{#if r.estado === 'pending' && (p.errores.length || p.avisos.length)}
							<tr class="nota">
								<td colspan="5">
									{#each p.errores as e (e)}<p class="error-pieza">{e}</p>{/each}
									{#each p.avisos as a (a)}<p class="aviso-pieza">{a}</p>{/each}
								</td>
							</tr>
						{/if}
					{/each}
				</tbody>
			</table>

			{#if r.estado === 'pending'}
				<p class="ayuda">
					{r.valeAhora
						? 'Checked again just now: it can be deployed as listed.'
						: 'Checked again just now: something changed since the agent asked, so it cannot be approved as it is.'}
				</p>
				<div class="acciones">
					<form
						method="POST"
						action="?tab=requests&/aprobar"
						use:enhance
						onsubmit={(e) => {
							if (
								!confirm(
									`Deploy ${r.piezas.length === 1 ? 'this decoy' : `these ${r.piezas.length} decoys`} now?`
								)
							)
								e.preventDefault();
						}}
					>
						<input type="hidden" name="id" value={r.id} />
						<button class="boton principal" disabled={!r.valeAhora || !r.tokenVale}
							>Approve and deploy</button
						>
					</form>
					<form method="POST" action="?tab=requests&/rechazar" use:enhance>
						<input type="hidden" name="id" value={r.id} />
						<button class="boton">Reject</button>
					</form>
				</div>
			{/if}
		</section>
	{/each}
{:else if pestana === 'new'}
	{#if form?.creado}
		<section class="panel bloque nuevo" aria-live="polite">
			<h2>Token "{form.creado.nombre}" created</h2>
			<p>
				Copy it now and store it in your secrets manager. <b>It will not be shown again</b>: the
				node only keeps a fingerprint of it.
			</p>
			<code class="mono token">{form.creado.token}</code>
			<p><CopiarTexto texto={form.creado.token} etiqueta="Copy token" /></p>
			<p class="ayuda">Next: <a href="?tab=connect">connect a client</a>.</p>
		</section>
	{:else if !data.puedeCrear}
		<p class="aviso">
			Tokens can only be created when you are signed in with your own account. Emergency, support
			and development sessions cannot create them.
		</p>
	{:else}
		<form class="panel bloque" method="POST" action="?tab=new&/crear" use:enhance>
			<label>
				<span>Name</span>
				<input
					name="nombre"
					maxlength={data.maxNombre}
					required
					placeholder="e.g. SOC agent, SIEM enrichment"
					autocomplete="off"
				/>
			</label>
			<fieldset>
				<legend>Scope</legend>
				<label class="opcion"><input type="checkbox" checked disabled /> Read</label>
				<p class="ayuda">
					Sensors, decoys, events and coverage, and the MCP tools that check coverage, propose
					decoys and draft deployments without saving anything. Every token has it.
				</p>
				<label class="opcion"
					><input type="checkbox" name="proponer" value="si" bind:checked={nuevoProponer} /> Propose deployments
					(with approval)</label
				>
				<p class="ayuda">
					Also lets the agent file deployment requests (<code class="mono">request_approval</code>).
					A request deploys nothing: an administrator approves or rejects it in the Requests tab. Up
					to
					{data.maxPendientes} pending requests per token; they expire after {data.caducidadPeticion}
					days.
				</p>
				<label class="opcion"
					><input type="checkbox" name="escribir" value="si" bind:checked={nuevoEscribir} /> Write: triage
					events</label
				>
				<p class="ayuda">
					Triage events, up to {data.limiteEscrituras}
					writes per minute. It cannot silence sources, stop decoys, change settings, run responses or
					deploy. For an integration that must not depend on your account, use a
					<a href="?tab=new-service">service account</a>.
				</p>
				{#if data.herramientasProbar.length}
					<label class="opcion"
						><input
							type="checkbox"
							name="probar"
							value="si"
							bind:checked={nuevoProbar}
							disabled={nuevoEscribir}
						/> Test: test decoys only</label
					>
					<p class="ayuda">{TEXTO_PROBAR}</p>
				{/if}
				<label class="opcion"
					><input type="checkbox" name="desplegar" value="si" bind:checked={nuevoDesplegar} /> Deploy
					decoys without approval</label
				>
				<p class="ayuda">
					Lets the agent deploy decoys right away (<code class="mono">deploy_decoys</code>), with
					the same checks as the Honeypots form and no one approving first. It only adds decoys: it
					never removes, stops or changes one. Up to {data.desplegarPorMinuto} calls per minute and {data.desplegarPorHora}
					per hour. Every deployment is recorded in the audit log and notifies administrators through
					their outputs. The token must expire within {data.maxDesplegar} days.
				</p>
				{@render elegirHerramientas(nuevoProponer, nuevoEscribir, nuevoProbar, nuevoDesplegar)}
			</fieldset>
			<label>
				<span>Expires</span>
				<select name="caduca">
					{#each data.caducidades.filter((d) => !nuevoDesplegar || d <= data.maxDesplegar) as d (d)}
						<option value={String(d)} selected={d === 90}>In {d} days</option>
					{/each}
				</select>
				{#if data.entra}
					<small class="ayuda"
						>You signed in with Microsoft Entra: your tokens must expire within {data.maxEntra} days.</small
					>
				{/if}
			</label>
			<button class="boton principal">Create token</button>
		</form>
	{/if}
{:else}
	<section class="panel bloque">
		<h2>Endpoints</h2>
		<dl class="datos">
			<dt>MCP server</dt>
			<dd><code class="mono">{urlMcp}</code> <CopiarTexto texto={urlMcp} /></dd>
			<dt>REST API</dt>
			<dd><code class="mono">{urlApi}</code></dd>
			<dt>Authentication</dt>
			<dd><code class="mono">Authorization: Bearer &lt;token&gt;</code></dd>
			<dt>MCP tools</dt>
			<dd>{data.herramientas.join(', ')}</dd>
			<dt>With the propose scope</dt>
			<dd>{data.herramientasProponer.join(', ')}</dd>
			<dt>With the write scope</dt>
			<dd>{data.herramientasEscribir.join(', ')}</dd>
			<dt>With the test scope (also with write)</dt>
			<dd>{data.herramientasProbar.join(', ')}</dd>
		</dl>
		<p class="ayuda">
			Use the address your client machine reaches this console on. If access to the console is
			limited to a list of addresses (Settings → Access), the client's address must be on it. Event
			data includes text written by attackers: it is returned inside fields named
			<code class="mono">untrusted</code>, and the tool descriptions tell the model to treat it as
			data, not instructions.
		</p>
	</section>

	<section class="panel bloque">
		<h2>Least privilege</h2>
		<p class="ayuda">
			Create one token or service account per client or agent, and limit it to the tools it needs (<a
				href="?tab=new">New token</a
			>
			→ Limit to some tools). A tool the token does not have is not listed to the client and cannot be
			called, and its REST resource answers
			<code class="mono">403 tool_not_allowed</code>.
		</p>
	</section>

	<section class="panel bloque">
		<h2>Claude Code</h2>
		<pre class="mono">{ejemploClaudeCode}</pre>
		<p><CopiarTexto texto={ejemploClaudeCode} /></p>
		<p class="ayuda">
			If this console uses its own certificate authority (Settings → Certificate), Claude Code must
			trust it: <a href="/ca-raiz.crt" download>download the root</a> and start Claude Code with
			<code class="mono">NODE_EXTRA_CA_CERTS=/path/to/ca-raiz.crt</code>. The same applies to the
			TypeScript SDK below.
		</p>
	</section>

	<section class="panel bloque">
		<h2>Codex</h2>
		<pre class="mono">{ejemploCodex}</pre>
		<p><CopiarTexto texto={ejemploCodex} /></p>
		<p class="ayuda">
			Codex reads the token from <code class="mono">SUGARDADDY_TOKEN</code> each time it starts, so
			it is not stored in its configuration. If this console uses its own certificate authority,
			<a href="/ca-raiz.crt" download>download the root</a> and add it to the trusted certificates of
			the computer that runs Codex.
		</p>
	</section>

	<section class="panel bloque">
		<h2>MCP TypeScript SDK</h2>
		<pre class="mono">{ejemploSdk}</pre>
		<p><CopiarTexto texto={ejemploSdk} /></p>
	</section>

	<section class="panel bloque">
		<h2>REST API</h2>
		<pre class="mono">{ejemploCurl}</pre>
		<p class="ayuda">
			Resources: <code class="mono">/sensors</code>, <code class="mono">/sensors/&lt;id&gt;</code>,
			<code class="mono">/decoys</code>, <code class="mono">/placements</code>,
			<code class="mono">/events</code>,
			<code class="mono">/events/&lt;id&gt;</code>, <code class="mono">/coverage</code>,
			<code class="mono">/stats</code>,
			<code class="mono">/ips/&lt;ip&gt;</code>, <code class="mono">/decoys/&lt;id&gt;</code>,
			<code class="mono">/targets</code> and <code class="mono">/catalog</code>. With the write
			scope: <code class="mono">PUT</code> or
			<code class="mono">DELETE /events/&lt;id&gt;/triage</code>, with a JSON body.
		</p>
	</section>
	<p class="ayuda">Only the clients listed here have been tested with this server.</p>
{/if}

<style>
	.cabecera {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
	}

	.intro {
		max-width: 760px;
	}

	.bloque {
		margin-bottom: 16px;
		padding: 18px 20px 20px;
		max-width: 760px;
	}

	.bloque h2,
	.sub {
		font-size: 16px;
		font-weight: 600;
	}

	.sub {
		margin-top: 24px;
	}

	form.bloque {
		display: grid;
		gap: 14px;
	}

	form.bloque > .boton {
		justify-self: start;
	}

	.vacio {
		padding: 16px 20px;
		margin: 0;
	}

	form.bloque label {
		display: grid;
		gap: 4px;
		max-width: 420px;
	}

	.herramientas summary {
		cursor: pointer;
		margin: 6px 0;
	}

	.herramientas .grupo {
		display: grid;
		gap: 4px;
		margin: 8px 0 0;
	}

	.herramientas .grupo.apagado {
		opacity: 0.55;
	}

	.herramientas small {
		color: var(--ink-2);
	}

	fieldset {
		border: 0;
		padding: 0;
		margin: 0;
	}

	.opcion {
		display: flex !important;
		align-items: center;
		gap: 6px;
	}

	td small {
		display: block;
		color: var(--ink-2);
	}

	.apagado {
		color: var(--ink-2);
	}

	.acciones-pestana {
		margin-bottom: 16px;
	}

	.caduca {
		font-weight: 600;
	}

	.acciones-fila {
		display: flex;
		flex-wrap: wrap;
		gap: 6px;
		align-items: center;
	}

	.acciones-fila form {
		display: flex;
		gap: 6px;
		align-items: center;
	}

	form.bloque label.ancho {
		max-width: 560px;
	}

	.token {
		display: block;
		padding: 10px 12px;
		border: 1px solid var(--line);
		border-radius: 6px;
		word-break: break-all;
		user-select: all;
	}

	pre {
		overflow-x: auto;
		padding: 10px 12px;
		border: 1px solid var(--line);
		border-radius: 6px;
		font-size: 12.5px;
		white-space: pre;
	}

	.datos {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: 6px 16px;
	}

	.datos dt {
		font-weight: 600;
	}

	.datos dd {
		margin: 0;
		word-break: break-all;
	}

	.peticion {
		max-width: 1000px;
	}

	.peticion h2 {
		display: flex;
		gap: 10px;
		align-items: baseline;
	}

	.estado {
		font-size: 12px;
		font-weight: 600;
		padding: 1px 8px;
		border: 1px solid var(--line);
		border-radius: 999px;
	}

	.estado.pending {
		border-color: currentColor;
	}

	/* El texto del agente, aparte y marcado: no se confunde con lo que dice la consola. */
	.agente {
		margin: 12px 0;
		padding: 10px 12px;
		border: 1px dashed var(--line);
		border-radius: 6px;
	}

	.agente .etiqueta {
		margin: 0 0 4px;
		font-size: 12px;
		color: var(--ink-2);
	}

	.agente .texto {
		margin: 0 0 8px;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

	.valores {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: 2px 10px;
		margin: 0;
		font-size: 12px;
	}

	.valor-largo {
		max-height: 320px;
		overflow: auto;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
		font-size: 12px;
		margin: 4px 0 0;
	}

	.valores dd {
		margin: 0;
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

	.nota td {
		padding-top: 0;
	}

	.error-pieza {
		display: block;
		margin: 2px 0;
		color: var(--danger, #b42318);
	}

	.aviso-pieza {
		margin: 2px 0;
		color: var(--ink-2);
	}

	.acciones {
		display: flex;
		gap: 8px;
	}

	/* Sin poder aprobar (algo cambió, o el token ya no vale), el botón se ve apagado. */
	.acciones .boton:disabled {
		opacity: 0.45;
		cursor: not-allowed;
	}
</style>

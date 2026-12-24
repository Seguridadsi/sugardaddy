<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!--
	Una página de error con el tema de la consola (antes salía la de SvelteKit, sin estilo):
	qué ha pasado en pocas palabras, sin detalles internos, y a dónde ir.
-->
<script lang="ts">
	import { page } from '$app/state';
	import { resolve } from '$app/paths';

	const estado = $derived(page.status);
	const titulo = $derived(
		estado === 404
			? 'Page not found'
			: estado === 403
				? 'Access denied'
				: estado >= 500
					? 'Something went wrong'
					: 'This request could not be completed'
	);
	const explicacion = $derived(
		estado === 404
			? 'The page you asked for does not exist or has moved.'
			: estado === 403
				? 'Your account does not have access to this page. Ask an administrator if you need it.'
				: estado >= 500
					? 'The console hit an error while loading this page. Try again in a moment; if it keeps happening, contact your administrator.'
					: (page.error?.message ?? 'Check the address and try again.')
	);
</script>

<svelte:head><title>{estado} · {titulo}</title></svelte:head>

<section class="panel error" role="alert">
	<p class="eyebrow">Error {estado}</p>
	<h1>{titulo}</h1>
	<p>{explicacion}</p>
	<p class="acciones">
		<a class="boton principal" href={resolve('/')}>Back to the dashboard</a>
		<button type="button" class="boton" onclick={() => history.back()}>Go back</button>
	</p>
</section>

<style>
	.error {
		max-width: 560px;
		margin: 64px auto;
		padding: 28px;
	}

	.error h1 {
		margin: 6px 0 10px;
	}

	.acciones {
		display: flex;
		flex-wrap: wrap;
		gap: 10px;
		margin-top: 18px;
	}
</style>

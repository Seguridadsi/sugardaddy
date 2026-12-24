<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	/*
	 * El mapa de la vista Live: cada país de origen de la última hora, del papel a la miel
	 * según sus eventos (escala logarítmica), un arco de cada origen al país de cada sensor
	 * con dirección pública, y un pulso en el país de cada evento que acaba de entrar. El
	 * mismo dibujo que el mapa de ataques privado del panel; los trazados y los centros de
	 * cada país vienen ya proyectados en mundo.json.
	 */
	import mundo from '#lib/mapa/mundo.json';
	import { nombrePais } from '#lib/formato.ts';

	type Origen = { pais: string; eventos: number; ips: number };
	type Sensor = { paisSensor: string; eventos: number; ips: number };
	type Flujo = {
		origen: string;
		sensor: string;
		eventos: number;
		ips: number;
		severidad: string;
	};

	let {
		origenes,
		sensores,
		flujos,
		pulsos,
		elegido = null,
		svg = $bindable()
	}: {
		origenes: Origen[];
		sensores: Sensor[];
		flujos: Flujo[];
		pulsos: { id: string; pais: string }[];
		/* La fila elegida en el listado: su país y su arco se resaltan, el resto se apaga. */
		elegido?: { pais: string | null; paisSensor: string | null } | null;
		/* El dibujo, para exportarlo a PNG desde la página. */
		svg?: SVGSVGElement;
	} = $props();
	const SEVERIDADES = [
		['critica', 'Critical'],
		['alta', 'High'],
		['media', 'Medium'],
		['baja', 'Low']
	] as const;
	const esElegido = (f: Flujo) =>
		!!elegido && f.origen === elegido.pais && f.sensor === elegido.paisSensor;

	const cifra = (n: number) => n.toLocaleString('en');
	const centro = new Map(mundo.paises.map((p) => [p.a2, p.c as [number, number]]));
	const porPais = $derived(new Map(origenes.map((o) => [o.pais, o])));
	const maximo = $derived(Math.max(1, ...origenes.map((o) => o.eventos)));
	const maxFlujo = $derived(Math.max(1, ...flujos.map((f) => f.eventos)));

	const luz = (n: number, max: number) => (n > 0 ? Math.log1p(n) / Math.log1p(max) : 0);
	const relleno = (a2: string) => {
		const o = porPais.get(a2);
		if (!o) return 'var(--surface-2)';
		const k = Math.round(15 + 85 * luz(o.eventos, maximo));
		return `color-mix(in srgb, var(--accent) ${k}%, var(--surface-2))`;
	};

	function arco(f: Flujo): string | null {
		const a = centro.get(f.origen);
		const b = centro.get(f.sensor);
		if (!a || !b || f.origen === f.sensor) return null;
		const [x1, y1] = a;
		const [x2, y2] = b;
		const d = Math.hypot(x2 - x1, y2 - y1);
		const cx = (x1 + x2) / 2;
		const cy = (y1 + y2) / 2 - Math.min(120, d * 0.3);
		return `M${x1},${y1} Q${cx},${cy} ${x2},${y2}`;
	}
	const arcos = $derived(
		flujos
			.map((f) => ({ f, d: arco(f) }))
			.filter((x): x is { f: Flujo; d: string } => !!x.d)
			.sort((x, y) => x.f.eventos - y.f.eventos)
	);
	const ancho = (n: number) => 0.6 + 3.4 * luz(n, maxFlujo);
	const puntos = $derived(
		pulsos.flatMap((p) => {
			const c = centro.get(p.pais);
			return c ? [{ id: p.id, x: c[0], y: c[1] }] : [];
		})
	);
</script>

<figure class="mapa">
	<svg
		bind:this={svg}
		class:con-eleccion={!!elegido}
		viewBox="0 0 {mundo.ancho} {mundo.alto}"
		role="img"
		aria-label="Source countries in the last hour and the sensors they hit"
	>
		<g class="tierra">
			{#each mundo.paises as p (p.a2)}
				{@const o = porPais.get(p.a2)}
				<path d={p.d} fill={relleno(p.a2)} class:elegido={elegido?.pais === p.a2}
					><title
						>{nombrePais(p.a2)}{o
							? `: ${cifra(o.eventos)} events from ${cifra(o.ips)} IPs`
							: ''}</title
					></path
				>
			{/each}
		</g>
		<g class="arcos">
			{#each arcos as { f, d } (`${f.origen}>${f.sensor}`)}
				<path
					{d}
					class="sev-{f.severidad}"
					class:elegido={esElegido(f)}
					stroke-width={esElegido(f) ? ancho(f.eventos) + 2 : ancho(f.eventos)}
					><title
						>{nombrePais(f.origen)} → sensor in {nombrePais(f.sensor)}: {cifra(f.eventos)} events</title
					></path
				>
			{/each}
		</g>
		<g class="sensores">
			{#each sensores as s (s.paisSensor)}
				{@const c = centro.get(s.paisSensor)}
				{#if c}
					<circle cx={c[0]} cy={c[1]} r="5"
						><title>Sensor in {nombrePais(s.paisSensor)}: {cifra(s.eventos)} events</title></circle
					>
				{/if}
			{/each}
		</g>
		<g class="pulsos" aria-hidden="true">
			{#each puntos as p (p.id)}
				<circle cx={p.x} cy={p.y} r="4" />
			{/each}
		</g>
	</svg>
	<figcaption>
		<span class="escala" aria-hidden="true"></span>
		<span>Fewer → more events from the country in the last hour (log scale)</span>
		{#each SEVERIDADES as [id, texto] (id)}
			<span class="linea sev-{id}" aria-hidden="true"></span><span>{texto}</span>
		{/each}
		<span class="marca-sensor" aria-hidden="true"></span><span>Sensor</span>
		<span class="marca-nuevo" aria-hidden="true"></span><span>New event</span>
	</figcaption>
</figure>

<style>
	.mapa {
		margin: 0;
		border: 1px solid var(--line);
		border-radius: var(--r);
		background: var(--surface);
		padding: 8px;
	}

	svg {
		display: block;
		width: 100%;
		height: auto;
	}

	.tierra path {
		stroke: var(--line);
		stroke-width: 0.4;
	}

	/* Cada arco, del color de la gravedad más alta de lo que pasó por él. */
	.arcos path {
		fill: none;
		stroke: var(--sev, var(--ink));
		stroke-opacity: 0.6;
		stroke-linecap: round;
		pointer-events: stroke;
	}

	.con-eleccion .arcos path:not(.elegido) {
		stroke-opacity: 0.12;
	}

	.arcos path.elegido {
		stroke-opacity: 1;
	}

	.tierra path.elegido {
		stroke: var(--ink);
		stroke-width: 1.5;
	}

	.sensores circle {
		fill: var(--surface);
		stroke: var(--ink);
		stroke-width: 2;
	}

	.pulsos circle {
		fill: none;
		stroke: var(--ink);
		stroke-width: 2;
		transform-box: fill-box;
		transform-origin: center;
		animation: pulso 2.4s ease-out forwards;
	}

	@keyframes pulso {
		from {
			transform: scale(1);
			opacity: 0.9;
		}
		to {
			transform: scale(5);
			opacity: 0;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.pulsos circle {
			animation: none;
			opacity: 0;
		}
	}

	figcaption {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		align-items: center;
		font-size: 12px;
		color: var(--ink-2);
		margin-top: 6px;
	}

	.escala {
		display: inline-block;
		width: 80px;
		height: 8px;
		border-radius: 4px;
		background: linear-gradient(
			to right,
			color-mix(in srgb, var(--accent) 15%, var(--surface-2)),
			var(--accent)
		);
	}

	.linea {
		display: inline-block;
		width: 18px;
		height: 3px;
		border-radius: 2px;
		background: var(--sev);
		margin-left: 6px;
	}

	.marca-sensor,
	.marca-nuevo {
		display: inline-block;
		box-sizing: border-box;
		width: 10px;
		height: 10px;
		border-radius: 50%;
		border: 2px solid var(--ink);
		margin-left: 10px;
	}

	.marca-nuevo {
		border-style: dotted;
	}
</style>

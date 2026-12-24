<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	/*
	 * El flujo país → trampa → tipo de evento → táctica, en SVG a mano: cada nodo es una
	 * barra de altura proporcional a sus eventos y cada enlace una banda curva del mismo
	 * grosor que lo que pasa por él. Sin librerías.
	 */
	import { nombrePais } from '#lib/formato.ts';
	type Nodo = { id: string; columna: number; nombre: string; eventos: number };
	type Enlace = { de: string; a: string; eventos: number };
	let { nodos, enlaces }: { nodos: Nodo[]; enlaces: Enlace[] } = $props();

	const ANCHO = 960;
	const ALTO = 460;
	const BARRA = 12;
	const HUECO = 10;
	const TITULOS = ['Source country', 'Honeypot', 'Event type', 'ATT&CK tactic'];
	const xDe = (c: number) => 8 + c * ((ANCHO - 16 - BARRA) / 3);
	const cifra = (n: number) => n.toLocaleString('en');
	const texto = (n: Nodo) =>
		n.columna === 0 && n.nombre !== 'Other'
			? n.nombre === '??'
				? 'Unknown'
				: nombrePais(n.nombre)
			: n.nombre;

	const dibujo = $derived.by(() => {
		const porColumna = [0, 1, 2, 3].map((c) => nodos.filter((n) => n.columna === c));
		const total = Math.max(1, ...porColumna.map((col) => col.reduce((a, n) => a + n.eventos, 0)));
		const huecos = Math.max(...porColumna.map((col) => col.length - 1), 0) * HUECO;
		const k = (ALTO - 30 - huecos) / total;
		const sitio = new Map<
			string,
			{ x: number; y: number; h: number; salida: number; entrada: number }
		>();
		for (const col of porColumna) {
			let y = 24;
			for (const n of col) {
				const h = Math.max(2, n.eventos * k);
				sitio.set(n.id, { x: xDe(n.columna), y, h, salida: y, entrada: y });
				y += h + HUECO;
			}
		}
		const bandas = [...enlaces]
			.sort((a, b) => b.eventos - a.eventos)
			.flatMap((l) => {
				const a = sitio.get(l.de);
				const b = sitio.get(l.a);
				if (!a || !b) return [];
				const g = Math.max(1, l.eventos * k);
				const y1 = a.salida + g / 2;
				const y2 = b.entrada + g / 2;
				a.salida += g;
				b.entrada += g;
				const x1 = a.x + BARRA;
				const x2 = b.x;
				const m = (x1 + x2) / 2;
				return [{ l, g, d: `M${x1},${y1} C${m},${y1} ${m},${y2} ${x2},${y2}` }];
			});
		return { sitio, bandas };
	});
</script>

<figure class="flujo">
	<svg
		viewBox="0 0 {ANCHO} {ALTO}"
		role="img"
		aria-label="Flow from source country to honeypot, event type and ATT&CK tactic"
	>
		{#each TITULOS as t, i (t)}
			<text
				class="titulo"
				x={xDe(i) + (i === 3 ? BARRA : 0)}
				y="12"
				text-anchor={i === 3 ? 'end' : 'start'}>{t}</text
			>
		{/each}
		<g class="bandas">
			{#each dibujo.bandas as b (`${b.l.de}>${b.l.a}`)}
				<path d={b.d} stroke-width={b.g}><title>{cifra(b.l.eventos)} events</title></path>
			{/each}
		</g>
		{#each nodos as n (n.id)}
			{@const p = dibujo.sitio.get(n.id)}
			{#if p}
				<rect x={p.x} y={p.y} width={BARRA} height={p.h}
					><title>{texto(n)}: {cifra(n.eventos)} events</title></rect
				>
				<text
					x={n.columna === 3 ? p.x - 4 : p.x + BARRA + 4}
					y={p.y + p.h / 2}
					dominant-baseline="middle"
					text-anchor={n.columna === 3 ? 'end' : 'start'}>{texto(n)}</text
				>
			{/if}
		{/each}
	</svg>
</figure>

<style>
	.flujo {
		margin: 0;
		overflow-x: auto;
	}

	svg {
		display: block;
		width: 100%;
		min-width: 560px;
		height: auto;
	}

	rect {
		fill: var(--ink);
	}

	.bandas path {
		fill: none;
		stroke: var(--accent);
		stroke-opacity: 0.35;
	}

	.bandas path:hover {
		stroke-opacity: 0.7;
	}

	text {
		font-size: 11px;
		fill: var(--ink);
		paint-order: stroke;
		stroke: var(--surface);
		stroke-width: 3px;
	}

	.titulo {
		font-weight: 600;
		fill: var(--ink-2);
	}
</style>

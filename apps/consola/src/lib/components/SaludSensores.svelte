<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!--
	La pestaña «Health» de Sensores (docs/diseno/salud.md): la máquina de cada
	sensor ahora, la serie del que se mira (24 horas o 7 días) y cómo corre cada
	una de sus trampas. Los avisos salen por Alerts and SIEM, con los umbrales
	que se ven aquí.
-->
<script lang="ts">
	import { page } from '$app/state';
	import SerieSalud from './SerieSalud.svelte';
	import { haceCuanto } from '#lib/formato.ts';

	type Ultima = {
		cuando: string;
		cpu: number | null;
		carga1: number | null;
		cpus: number | null;
		memoriaTotal: number | null;
		memoriaLibre: number | null;
		discoTotal: number | null;
		discoLibre: number | null;
		trampas: {
			id: string;
			enMarcha: boolean;
			estado: string;
			reinicios: number;
			desde?: string;
			sinMemoria?: boolean;
			sinMemoriaDesde?: string;
		}[];
		procesos?: Record<string, { hace: number; fallos: number }> | null;
		colaPendiente?: number | null;
		colaSinEntregar?: number | null;
		colaDescartando?: boolean | null;
		reloj?: number | null;
	};
	type Canario = {
		cuando: string;
		clave: string;
		texto: string;
		fallos: number;
		ultimoOk: string | null;
		segundos: number | null;
	};
	type Tarea = {
		nombre: string;
		que: string;
		cadaMs: number;
		desde: number | null;
		ultimoOk: number | null;
		fallos: number;
	};
	let {
		salud,
		sensores,
		ahora,
		community = false
	}: {
		salud: {
			sensor: string | null;
			rango: '24h' | '7d';
			ultimas: Record<string, Ultima>;
			serie: {
				cuando: string;
				cpu: number | null;
				memoria: number | null;
				disco: number | null;
				carga1: number | null;
			}[];
			nombresTrampa: Record<string, string>;
			canario: Record<string, Canario>;
			tareas: Tarea[];
		};
		sensores: { id: string; nombre: string }[];
		ahora: number;
		/* En Community no hay Avisos y SIEM: la nota dice que es de Cloud. */
		community?: boolean;
	} = $props();

	const usado = (total: number | null, libre: number | null) =>
		total && libre !== null ? Math.min(1, Math.max(0, 1 - libre / total)) : null;
	const pct = (f: number | null) => (f === null ? '—' : `${Math.round(f * 100)} %`);
	const bytes = (n: number | null) => {
		if (n === null) return '—';
		const u = ['B', 'KB', 'MB', 'GB', 'TB'];
		let i = 0;
		let v = n;
		while (v >= 1024 && i < u.length - 1) {
			v /= 1024;
			i++;
		}
		return `${v >= 10 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
	};
	/* Rojo desde el umbral del aviso, ámbar un poco antes. */
	const nivel = (f: number | null, aviso: number) =>
		f === null ? '' : f >= aviso ? 'mal' : f >= aviso - 0.1 ? 'ojo' : 'bien';

	const enlace = (cambios: Record<string, string>) => {
		const p = new URLSearchParams(page.url.search);
		p.set('tab', 'health');
		for (const [k, v] of Object.entries(cambios)) p.set(k, v);
		return `${page.url.pathname}?${p}`;
	};

	const elegido = $derived(sensores.find((x) => x.id === salud.sensor));
	const ultima = $derived(salud.sensor ? salud.ultimas[salud.sensor] : undefined);
	const desde = $derived(ahora - (salud.rango === '24h' ? 1 : 7) * 86_400_000);
	const serie = (campo: 'cpu' | 'memoria' | 'disco', escala: number) =>
		salud.serie.map((p) => ({
			cuando: p.cuando,
			valor: p[campo] === null ? null : (p[campo] as number) * escala
		}));
	/* Los trabajos del sensor (docs/diseno/salud.md, «Procesos»). */
	const PROCESOS: Record<string, string> = {
		plan: 'Fetching its plan',
		despliegue: 'Deploying honeypots',
		estado: 'Reporting their state'
	};
	const segundosTexto = (n: number) =>
		n < 90 ? `${n} s` : n < 5400 ? `${Math.round(n / 60)} min` : `${Math.round(n / 3600)} h`;
	/* La comprobación de punta a punta de una trampa (canario.ts), en una línea. */
	const canarioTexto = (c: Canario | undefined) => {
		if (!c) return { texto: 'Not checked yet', clase: 'tenue' };
		if (c.clave === 'ok')
			return {
				texto: `Detects · ${haceCuanto(c.cuando, ahora)}${c.segundos != null ? ` (${segundosTexto(c.segundos)})` : ''}`,
				clase: 'bien'
			};
		if (c.clave === 'no-llego')
			return {
				texto: `Event did not arrive${c.fallos > 1 ? ` (${c.fallos} times in a row)` : ''}`,
				clase: c.fallos >= 2 ? 'mal' : 'ojo'
			};
		if (c.clave === 'error') return { texto: 'Could not check it last time', clase: 'ojo' };
		return { texto: 'Checked by hand only', clase: 'tenue' };
	};
	const estadoTrampa: Record<string, string> = {
		running: 'Running',
		restarting: 'Restarting',
		exited: 'Stopped',
		dead: 'Dead',
		created: 'Not started',
		paused: 'Paused',
		removing: 'Being removed',
		unhealthy: 'Not answering its health check',
		unknown: 'Unknown'
	};
</script>

<section class="panel">
	<table>
		<thead>
			<tr>
				<th>Sensor</th>
				<th class="num">CPU</th>
				<th class="num">Memory</th>
				<th class="num">Disk</th>
				<th class="num">Honeypots running</th>
				<th>Last sample</th>
			</tr>
		</thead>
		<tbody>
			{#each sensores as x (x.id)}
				{@const u = salud.ultimas[x.id]}
				{@const mem = u ? usado(u.memoriaTotal, u.memoriaLibre) : null}
				{@const disco = u ? usado(u.discoTotal, u.discoLibre) : null}
				<tr class:elegido={x.id === salud.sensor}>
					<td><a href={enlace({ sensor: x.id })}>{x.nombre}</a></td>
					{#if u}
						<td class="num {nivel(u.cpu === null ? null : u.cpu / 100, 0.9)}"
							>{u.cpu === null ? '—' : `${Math.round(u.cpu)} %`}</td
						>
						<td class="num {nivel(mem, 0.9)}">{pct(mem)}</td>
						<td class="num {nivel(disco, 0.85)}">{pct(disco)}</td>
						<td class="num">{u.trampas.filter((t) => t.enMarcha).length} / {u.trampas.length}</td>
						<td>{haceCuanto(u.cuando, ahora)}</td>
					{:else}
						<td colspan="5" class="tenue"
							>No recent sample: the sensor is down or runs an older version.</td
						>
					{/if}
				</tr>
			{/each}
		</tbody>
	</table>
</section>

{#if elegido}
	<section class="panel detalle">
		<div class="titulo">
			<h2>{elegido.nombre}</h2>
			<nav aria-label="Period">
				<a href={enlace({ range: '24h' })} aria-current={salud.rango === '24h' ? 'page' : undefined}
					>24 hours</a
				>
				<a href={enlace({ range: '7d' })} aria-current={salud.rango === '7d' ? 'page' : undefined}
					>7 days</a
				>
			</nav>
		</div>
		{#if ultima}
			<p class="tenue">
				{ultima.cpus ?? '?'} processors · load {ultima.carga1 ?? '—'} · memory {bytes(
					ultima.memoriaLibre
				)} free of {bytes(ultima.memoriaTotal)} · disk {bytes(ultima.discoLibre)} free of {bytes(
					ultima.discoTotal
				)}
			</p>
			{#if ultima.colaPendiente != null}
				{@const atascada = (ultima.colaSinEntregar ?? 0) >= 15 * 60}
				{@const reloj = ultima.reloj ?? 0}
				<p class="tenue">
					Events waiting for the console:
					<span class={atascada || ultima.colaDescartando ? 'mal' : ''}
						>{ultima.colaPendiente ? bytes(ultima.colaPendiente) : 'none'}{atascada
							? `, for ${Math.round((ultima.colaSinEntregar ?? 0) / 60)} min`
							: ''}{ultima.colaDescartando ? ' (discarding: queue full)' : ''}</span
					>
					· clock
					<span class={Math.abs(reloj) > 120 ? 'mal' : ''}
						>{Math.abs(reloj) <= 2
							? 'in sync with the console'
							: `${Math.abs(reloj)} s ${reloj > 0 ? 'ahead' : 'behind'}`}</span
					>
				</p>
			{/if}
			{#if ultima.procesos && Object.keys(ultima.procesos).length}
				<p class="tenue">
					{#each Object.entries(ultima.procesos).toSorted( ([a], [b]) => a.localeCompare(b) ) as [n, p], i (n)}
						{#if i}·{/if}
						{PROCESOS[n] ?? n}:
						<span class={p.hace >= 600 ? 'mal' : ''}
							>{p.hace < 60 ? 'OK' : `no success for ${segundosTexto(p.hace)}`}{p.fallos
								? `, ${p.fallos} failures in a row`
								: ''}</span
						>
					{/each}
				</p>
			{/if}
		{/if}
		<div class="series">
			<SerieSalud
				titulo="CPU"
				puntos={serie('cpu', 1)}
				umbral={90}
				{desde}
				hasta={ahora}
				actual={ultima?.cpu == null ? '—' : `${Math.round(ultima.cpu)} %`}
			/>
			<SerieSalud
				titulo="Memory used"
				puntos={serie('memoria', 100)}
				umbral={90}
				{desde}
				hasta={ahora}
				actual={ultima ? pct(usado(ultima.memoriaTotal, ultima.memoriaLibre)) : '—'}
			/>
			<SerieSalud
				titulo="Disk used"
				puntos={serie('disco', 100)}
				umbral={85}
				{desde}
				hasta={ahora}
				actual={ultima ? pct(usado(ultima.discoTotal, ultima.discoLibre)) : '—'}
			/>
		</div>

		{#if ultima?.trampas.length}
			<h3>Honeypots on this sensor</h3>
			<table>
				<thead>
					<tr>
						<th>Honeypot</th>
						<th>State</th>
						<th class="num">Restarts</th>
						<th>Running since</th>
						{#if !community}<th>End-to-end check</th>{/if}
					</tr>
				</thead>
				<tbody>
					{#each ultima.trampas as t (t.id)}
						{@const c = salud.canario[t.id]}
						{@const ct = canarioTexto(c)}
						<tr>
							<td>{salud.nombresTrampa[t.id] ?? t.id}</td>
							<td class={t.enMarcha ? 'bien' : 'mal'}>{estadoTrampa[t.estado] ?? t.estado}</td>
							<td class="num">{t.reinicios}</td>
							<td
								>{t.desde ? haceCuanto(t.desde, ahora).replace(' ago', '') : '—'}{#if t.sinMemoria}
									<span class="mal">
										· killed for lack of memory{t.sinMemoriaDesde
											? ` ${haceCuanto(t.sinMemoriaDesde, ahora)}`
											: ''}</span
									>{/if}</td
							>
							{#if !community}<td class={ct.clase} title={c?.texto ?? ''}>{ct.texto}</td>{/if}
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
		{#if !community}
			<p class="tenue nota">
				Every 6 hours the console probes each honeypot its sensor can reach on its own and checks
				that the event gets here (end-to-end check). Those test events do not alert and are hidden
				from the event list; you see them on the honeypot's own events.
			</p>
		{/if}
		<p class="tenue nota">
			{community ? 'With Cloud, ' : ''}Alerts and SIEM sends a health alert when the disk passes 85
			% (and again at 95 %), when less than 10 % of memory is available for 5 minutes, when the CPU
			stays above 90 % for 15 minutes, when its events wait more than 15 minutes for this console or
			are being discarded, when its clock is more than 2 minutes off, when it cannot fetch its plan,
			deploy or report for 10 minutes, when a honeypot restarts 3 times in half an hour or is killed
			for lack of memory, when the end-to-end check of a honeypot fails twice in a row, and when a
			honeypot that used to receive events receives none for 48 hours. Samples are kept for 7 days.
		</p>
	</section>
{/if}

{#if salud.tareas.length}
	<section class="panel detalle">
		<h2>Console tasks</h2>
		<table>
			<thead>
				<tr>
					<th>What it does</th>
					<th>Every</th>
					<th>Last success</th>
					<th>State</th>
				</tr>
			</thead>
			<tbody>
				{#each salud.tareas as t (t.nombre)}
					{@const colgada =
						t.desde !== null && ahora - t.desde >= Math.max(1_800_000, 3 * t.cadaMs)}
					<tr>
						<td>{t.que.charAt(0).toUpperCase() + t.que.slice(1)}</td>
						<td>{segundosTexto(Math.round(t.cadaMs / 1000))}</td>
						<td>{t.ultimoOk ? haceCuanto(new Date(t.ultimoOk).toISOString(), ahora) : '—'}</td>
						<td class={colgada || t.fallos >= 3 ? 'mal' : t.fallos ? 'ojo' : 'bien'}
							>{colgada
								? 'Stuck'
								: t.fallos
									? `${t.fallos} failures in a row`
									: t.desde !== null
										? 'Running'
										: t.ultimoOk
											? 'OK'
											: 'Not run yet'}</td
						>
					</tr>
				{/each}
			</tbody>
		</table>
		<p class="tenue nota">
			{community ? 'With Cloud, ' : ''}Alerts and SIEM sends a health alert when a task fails 3
			times in a row or does not finish in three times its interval. If this console stops entirely,
			the central panel notices the missing heartbeat.
		</p>
	</section>
{/if}

<style>
	/* Las tablas como las de Sensores (sus estilos son de su página). */
	.panel:has(> table) {
		overflow-x: auto;
		margin-bottom: 16px;
	}
	.detalle {
		padding: 16px 18px;
	}
	.detalle h2 {
		margin: 0;
	}
	table {
		width: 100%;
		border-collapse: collapse;
		font-size: 13.5px;
	}
	th {
		text-align: left;
		font-size: 11.5px;
		font-weight: 600;
		color: var(--ink-3);
		padding: 12px 16px 9px;
		border-bottom: 1px solid var(--line);
	}
	td {
		padding: 11px 16px;
		border-bottom: 1px solid var(--line);
		vertical-align: middle;
	}
	tr:last-child td {
		border-bottom: none;
	}
	.detalle table {
		border: 1px solid var(--line);
	}
	.titulo {
		display: flex;
		align-items: baseline;
		justify-content: space-between;
		gap: 12px;
		flex-wrap: wrap;
	}
	.titulo nav a {
		margin-left: 14px;
		font-size: 13.5px;
		color: var(--ink-2);
		text-decoration: none;
		border-bottom: 2px solid transparent;
	}
	.titulo nav a[aria-current='page'] {
		color: var(--ink);
		border-bottom-color: var(--accent);
	}
	.series {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
		gap: 12px;
		margin: 14px 0 18px;
	}
	h3 {
		margin: 18px 0 8px;
		font-size: 15px;
	}
	.num {
		text-align: right;
		font-variant-numeric: tabular-nums;
		white-space: nowrap;
	}
	tr.elegido td {
		background: var(--surface-2);
	}
	.tenue {
		color: var(--ink-3);
	}
	.nota {
		margin-top: 14px;
		font-size: 13px;
	}
	.bien {
		color: var(--ok);
	}
	.ojo {
		color: var(--warn);
	}
	.mal {
		color: var(--crit);
		font-weight: 600;
	}
</style>

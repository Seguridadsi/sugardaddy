<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { untrack } from 'svelte';
	import { resolve } from '$app/paths';
	import { AVISO_SIN_IMAGENES, TEXTO_AJENO, TEXTO_DERECHO } from '#lib/clonar-derecho.ts';
	import type { EsquemaParametros } from '@sugardaddy/contrato';
	import { regexLineal } from '@sugardaddy/contrato/regex-lineal';

	/*
	 * Pinta un formulario a partir del esquema de parámetros de un módulo. Así un
	 * módulo nuevo no necesita GUI propia. Las restricciones del navegador
	 * (pattern, min, max) son solo comodidad: quien decide es el servidor.
	 */
	type Campo = {
		type?: string;
		title?: string;
		description?: string;
		enum?: string[];
		default?: unknown;
		pattern?: string;
		format?: string;
		minimum?: number;
		maximum?: number;
		/* Extensiones de Sugardaddy: nombre de cada opción y texto de varias líneas. */
		'x-opciones'?: Record<string, string>;
		'x-multilinea'?: boolean;
		/* Un texto de varias líneas que también se puede cargar de un fichero: los tipos, «.pem,.crt». */
		'x-fichero'?: string;
		/* Un HTML: además de pegarlo, se puede subir de un fichero o clonar de una dirección. */
		'x-html'?: boolean;
		maxLength?: number;
		/* Elegir una trampa del cliente de esos módulos (§2.5). */
		'x-trampa'?: { modulos?: string[] };
		/* Elegir un producto que imitar, de los emulados en el panel (fichas-productos.ts). */
		'x-producto'?: boolean;
		/* Lo rellena la consola con la ficha del producto: no se enseña ni se manda. */
		'x-ficha'?: string;
		/*
		 * Solo se pide cuando otro parámetro (un desplegable) vale eso: el modo
		 * del correo. Si aquel tampoco se pide, este no (el gestor del ticket).
		 */
		'x-si'?: { campo: string; valor: string };
		/* Obligatorio cuando se pide (con x-si, el servidor lo comprueba en su modo). */
		'x-obligatorio'?: boolean;
		/* Un sí/no que se pinta como casilla (con su texto al lado) en vez de desplegable. */
		'x-casilla'?: boolean;
		/* Su valor por defecto depende de lo elegido en otro desplegable (el puerto según el producto). */
		'x-segun'?: { campo: string; valores: Record<string, unknown> };
	};
	/* Una trampa a la que puede apuntar un parámetro x-trampa; con motivo, no se puede elegir. */
	type Objetivo = {
		id: string;
		nombre: string;
		destino: string;
		motivo: string | null;
		externa?: boolean;
	};

	let {
		esquema,
		valores = {},
		objetivos = {},
		elegidos = $bindable(),
		prefijo = 'p'
	}: {
		esquema: EsquemaParametros;
		valores?: Record<string, unknown>;
		/* Las opciones de cada parámetro x-trampa, que calcula el servidor. */
		objetivos?: Record<string, Objetivo[]>;
		/* Lo elegido ahora en cada desplegable (para x-si); quien lo enlaza lo ve cambiar. */
		elegidos?: Record<string, string>;
		/*
		 * Con qué empiezan el nombre y el id de cada campo («p.puerto», «p-puerto»).
		 * Otro prefijo deja poner varios formularios en la misma página sin que
		 * choquen: el constructor de plantillas pinta uno por honeypot.
		 */
		prefijo?: string;
	} = $props();

	const campos = $derived(Object.entries(esquema.properties) as [string, Campo][]);
	/*
	 * Un desplegable sin default empieza en su primera opción: con '' el
	 * navegador no marcaba ninguna, salía vacío y el formulario no la mandaba.
	 */
	const valor = (k: string, c: Campo) => String(valores[k] ?? c.default ?? c.enum?.[0] ?? '');
	if (!elegidos)
		elegidos = untrack(() =>
			Object.fromEntries(
				(Object.entries(esquema.properties) as [string, Campo][])
					.filter(([, c]) => c.enum)
					.map(([k, c]) => [k, valor(k, c)])
			)
		);
	/*
	 * x-segun: el valor por defecto de un campo según lo elegido en otro. Al
	 * cambiar aquel, el campo sigue al nuevo default si aún tenía el del
	 * anterior; si quien despliega escribió otro, se queda el suyo.
	 */
	const defaultSegun = (c: Campo, opcion: string | undefined) => {
		const xs = c['x-segun'];
		return String(
			(xs && opcion !== undefined && Object.hasOwn(xs.valores, opcion)
				? xs.valores[opcion]
				: null) ??
				c.default ??
				''
		);
	};
	let segun = $state<Record<string, string>>(
		untrack(() =>
			Object.fromEntries(
				(Object.entries(esquema.properties) as [string, Campo][])
					.filter(([, c]) => c['x-segun'])
					.map(([k, c]) => {
						const de = c['x-segun']!.campo;
						const elegido = elegidos?.[de] ?? valor(de, esquema.properties[de] as Campo);
						return [k, valores[k] !== undefined ? String(valores[k]) : defaultSegun(c, elegido)];
					})
			)
		)
	);
	function elegir(clave: string, nuevo: string) {
		const antes = elegidos?.[clave];
		for (const [k, c] of campos)
			if (c['x-segun']?.campo === clave && segun[k] === defaultSegun(c, antes))
				segun[k] = defaultSegun(c, nuevo);
		elegidos = { ...elegidos, [clave]: nuevo };
	}
	const visible = (c: Campo | undefined, vistos: string[] = []): boolean => {
		const si = c?.['x-si'];
		return (
			!si ||
			(elegidos?.[si.campo] === si.valor &&
				!vistos.includes(si.campo) &&
				visible(esquema.properties[si.campo] as Campo | undefined, [...vistos, si.campo]))
		);
	};
	const obligatorio = (k: string) =>
		(esquema.required?.includes(k) ?? false) ||
		!!(esquema.properties[k] as Campo | undefined)?.['x-obligatorio'];
	/*
	 * El pattern del esquema busca dentro del valor (JSON Schema: «^https://»
	 * es «empieza por https://»); el del navegador tiene que casar con todo el
	 * valor. Sin traducirlo, ninguna dirección pasaba de «^https://».
	 */
	function patronHtml(p: string | undefined): string | undefined {
		if (!p) return undefined;
		const desde = p.startsWith('^') ? p.slice(1) : `.*(?:${p})`;
		return desde.endsWith('$') && !desde.endsWith('\\$') ? desde.slice(0, -1) : `(?:${desde}).*`;
	}
	/*
	 * El pattern puede ser de un partner, y el atributo pattern lo corre el RegExp del
	 * navegador, que retrocede: ^(a+)+$ colgaría la pestaña de quien despliega (auditoría
	 * de código 2026-11-27, índice 54). Si cabe en el motor lineal del contrato, se comprueba
	 * con él (setCustomValidity); si no, solo puede ser uno nuestro (los de partner que no
	 * caben se rechazan al leer el catálogo) y va con el atributo, como antes.
	 */
	function lineal(p: string | undefined): { test(s: string): boolean } | null {
		if (!p) return null;
		try {
			return regexLineal(p);
		} catch {
			return null;
		}
	}
	function patronLineal(el: HTMLInputElement, p: string | undefined) {
		let r = lineal(p);
		const comprobar = () =>
			el.setCustomValidity(
				!r || el.value === '' || r.test(el.value) ? '' : 'Please match the requested format.'
			);
		comprobar();
		el.addEventListener('input', comprobar);
		return {
			update(nuevo: string | undefined) {
				r = lineal(nuevo);
				comprobar();
			},
			destroy() {
				el.removeEventListener('input', comprobar);
			}
		};
	}
	/*
	 * x-html: el HTML se puede subir de un fichero (se lee aquí, en el
	 * navegador) o clonar de una dirección (lo baja la consola, con sus
	 * guardas). Las dos cosas solo rellenan el cuadro: quien despliega lo ve,
	 * lo retoca y lo guarda con el resto del formulario.
	 */
	let html = $state<Record<string, string>>(
		untrack(() =>
			Object.fromEntries(
				(Object.entries(esquema.properties) as [string, Campo][])
					.filter(([, c]) => c['x-html'])
					.map(([k, c]) => [k, valor(k, c)])
			)
		)
	);
	/*
	 * derecho: la casilla de que se puede copiar la página; el servidor la vuelve a exigir.
	 * pideAjeno: el servidor contestó que la dirección no es de la empresa (409), y hace
	 * falta la segunda casilla (ajeno) para volver a pedirla.
	 */
	type EstadoClon = {
		url: string;
		derecho: boolean;
		ajeno: boolean;
		pideAjeno: boolean;
		ocupado: boolean;
		aviso: string;
		mal: boolean;
	};
	let clon = $state<Record<string, EstadoClon>>({});
	const estadoClon = (k: string): EstadoClon =>
		clon[k] ?? {
			url: '',
			derecho: false,
			ajeno: false,
			pideAjeno: false,
			ocupado: false,
			aviso: '',
			mal: false
		};
	const kb = (n: number) => `${Math.ceil(n / 1000)} KB`;
	async function subirHtml(k: string, c: Campo, e: Event & { currentTarget: HTMLInputElement }) {
		const fichero = e.currentTarget.files?.[0];
		e.currentTarget.value = '';
		if (!fichero) return;
		const max = c.maxLength ?? Infinity;
		const texto = fichero.size > max * 4 ? null : await fichero.text();
		if (texto === null || texto.length > max) {
			clon[k] = {
				...estadoClon(k),
				mal: true,
				aviso: `${fichero.name} is larger than the ${kb(max)} the decoy holds`
			};
			return;
		}
		html[k] = texto;
		clon[k] = {
			...estadoClon(k),
			mal: false,
			aviso: `${fichero.name} loaded (${kb(texto.length)})`
		};
	}
	/*
	 * x-fichero: un texto de varias líneas (un certificado en PEM) cargado de
	 * un fichero, que lee el navegador: solo rellena el cuadro, que es lo que
	 * se guarda.
	 */
	let avisoCarga = $state<Record<string, string>>({});
	async function cargarTexto(k: string, e: Event & { currentTarget: HTMLInputElement }) {
		const fichero = e.currentTarget.files?.[0];
		e.currentTarget.value = '';
		if (!fichero) return;
		const max = (esquema.properties[k] as Campo | undefined)?.maxLength ?? 64 * 1024;
		if (fichero.size > max) {
			avisoCarga = { ...avisoCarga, [k]: `${fichero.name} is larger than ${kb(max)}` };
			return;
		}
		const cuadro = document.getElementById(`${prefijo}-${k}`) as HTMLTextAreaElement | null;
		if (cuadro) cuadro.value = await fichero.text();
		avisoCarga = { ...avisoCarga, [k]: `${fichero.name} loaded: it is stored when you save` };
	}
	async function clonarHtml(k: string) {
		const actual = estadoClon(k);
		const url = actual.url.trim();
		const { derecho, pideAjeno } = actual;
		const ajeno = pideAjeno && actual.ajeno;
		if (!url || !derecho || (pideAjeno && !ajeno)) return;
		clon[k] = { ...actual, url, ocupado: true, aviso: '', mal: false };
		try {
			const r = await fetch('/decoys/clone', {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({ url, derecho, ...(ajeno ? { ajeno } : {}) })
			});
			const d = (await r.json()) as {
				html?: string;
				error?: string;
				ajeno?: boolean;
				certificado?: string;
			};
			if (r.status === 409 && d.ajeno) {
				clon[k] = {
					...actual,
					url,
					ajeno: false,
					pideAjeno: true,
					ocupado: false,
					mal: true,
					aviso: d.error ?? "This address is not one of your organization's domains."
				};
				return;
			}
			if (!r.ok || typeof d.html !== 'string')
				throw new Error(d.error ?? 'Could not clone the page');
			html[k] = d.html;
			clon[k] = {
				...actual,
				url,
				ocupado: false,
				mal: false,
				aviso: `Page cloned (${kb(d.html.length)}). ${AVISO_SIN_IMAGENES}${d.certificado ? ` ${d.certificado}` : ''} Review it before saving.`
			};
		} catch (err) {
			clon[k] = { ...actual, url, ocupado: false, mal: true, aviso: (err as Error).message };
		}
	}

	/* Sin nada elegido, la única que vale ya va elegida. */
	function objetivoDe(k: string) {
		if (valores[k] !== undefined) return String(valores[k]);
		const validos = (objetivos[k] ?? []).filter((o) => !o.motivo);
		return validos.length === 1 ? validos[0].id : '';
	}
</script>

{#each campos.filter(([, c]) => visible(c) && !c['x-ficha']) as [clave, c] (clave)}
	<div class="campo">
		{#if c['x-casilla']}
			<label class="casilla">
				<input
					id="{prefijo}-{clave}"
					name="{prefijo}.{clave}"
					type="checkbox"
					value="true"
					checked={valor(clave, c) === 'true'}
				/>
				{c.title ?? clave}
			</label>
		{:else}
			<label for="{prefijo}-{clave}">
				{c.title ?? clave}
				{#if !obligatorio(clave)}<small>optional</small>{/if}
			</label>
		{/if}
		{#if c['x-casilla']}
			<!-- ya pintada arriba -->
		{:else if c['x-producto']}
			{@const opciones = objetivos[clave] ?? []}
			<select id="{prefijo}-{clave}" name="{prefijo}.{clave}" value={valor(clave, c)}>
				<option value="">None: the website as it is</option>
				{#each opciones as o (o.id)}
					<option value={o.id}>{o.nombre}</option>
				{/each}
			</select>
			{#if !opciones.length}
				<small>No products to imitate yet: your provider emulates them from Central.</small>
			{/if}
		{:else if c['x-trampa']}
			{@const opciones = objetivos[clave] ?? []}
			<select
				id="{prefijo}-{clave}"
				name="{prefijo}.{clave}"
				value={objetivoDe(clave)}
				required={obligatorio(clave)}
			>
				<option value="" disabled
					>{opciones.length ? 'Choose a honeypot' : 'You have no honeypots of this type'}</option
				>
				{#each opciones as o (o.id)}
					<option value={o.id} disabled={!!o.motivo}
						>{o.nombre}{o.destino ? ` · on ${o.destino}` : ''}{o.externa
							? ' · faces the internet'
							: ''}{o.motivo ? ` (${o.motivo})` : ''}</option
					>
				{/each}
			</select>
		{:else if c.enum}
			<!-- Lo elegido manda: un desplegable que se esconde y vuelve a salir conserva lo que tenía. -->
			<select
				id="{prefijo}-{clave}"
				name="{prefijo}.{clave}"
				value={elegidos?.[clave] ?? valor(clave, c)}
				onchange={(e) => elegir(clave, e.currentTarget.value)}
			>
				{#each c.enum as op (op)}
					<option value={op}>{c['x-opciones']?.[op] ?? op}</option>
				{/each}
			</select>
		{:else if c.type === 'integer' || c.type === 'number'}
			<input
				id="{prefijo}-{clave}"
				name="{prefijo}.{clave}"
				type="number"
				step={c.type === 'integer' ? 1 : 'any'}
				min={c.minimum}
				max={c.maximum}
				value={c['x-segun'] ? segun[clave] : valor(clave, c)}
				oninput={c['x-segun']
					? (e: Event & { currentTarget: HTMLInputElement }) =>
							(segun[clave] = e.currentTarget.value)
					: undefined}
				required={obligatorio(clave)}
				class="mono"
			/>
		{:else if c.type === 'boolean'}
			<select id="{prefijo}-{clave}" name="{prefijo}.{clave}" value={valor(clave, c) || 'false'}>
				<option value="true">Yes</option>
				<option value="false">No</option>
			</select>
		{:else if c['x-html']}
			{@const ec = estadoClon(clave)}
			<div class="html-origen">
				<label class="subir">
					Upload an HTML file
					<input
						type="file"
						accept=".html,.htm,text/html"
						onchange={(e) => subirHtml(clave, c, e)}
					/>
				</label>
				<span class="o">or</span>
				<input
					type="url"
					class="mono"
					placeholder="https://intranet.example.com/login"
					aria-label="Address of the page to clone"
					value={ec.url}
					oninput={(e) =>
						(clon[clave] = { ...ec, url: e.currentTarget.value, ajeno: false, pideAjeno: false })}
					onkeydown={(e) => {
						if (e.key === 'Enter') {
							e.preventDefault();
							clonarHtml(clave);
						}
					}}
				/>
				<button
					type="button"
					class="boton"
					disabled={ec.ocupado || !ec.url.trim() || !ec.derecho || (ec.pideAjeno && !ec.ajeno)}
					onclick={() => clonarHtml(clave)}>{ec.ocupado ? 'Cloning…' : 'Clone page'}</button
				>
			</div>
			<label class="derecho">
				<input
					type="checkbox"
					checked={ec.derecho}
					onchange={(e) => (clon[clave] = { ...ec, derecho: e.currentTarget.checked })}
				/>
				<span>{TEXTO_DERECHO}</span>
			</label>
			{#if ec.pideAjeno}
				<label class="derecho">
					<input
						type="checkbox"
						checked={ec.ajeno}
						onchange={(e) => (clon[clave] = { ...ec, ajeno: e.currentTarget.checked })}
					/>
					<span>{TEXTO_AJENO}</span>
				</label>
			{/if}
			{#if ec.aviso}<p class="ayuda" class:mal={ec.mal} role="status">{ec.aviso}</p>{/if}
			<textarea
				id="{prefijo}-{clave}"
				name="{prefijo}.{clave}"
				rows="10"
				maxlength={c.maxLength}
				required={obligatorio(clave)}
				class="mono"
				spellcheck="false"
				bind:value={html[clave]}></textarea>
		{:else if c['x-multilinea']}
			{#if c['x-fichero']}
				<label class="subir">
					Load from a file
					<input type="file" accept={c['x-fichero']} onchange={(e) => cargarTexto(clave, e)} />
				</label>
				{#if avisoCarga[clave]}<p class="ayuda" role="status">{avisoCarga[clave]}</p>{/if}
			{/if}
			<textarea
				id="{prefijo}-{clave}"
				name="{prefijo}.{clave}"
				rows="6"
				required={obligatorio(clave)}
				class="mono"
				spellcheck="false">{valor(clave, c)}</textarea
			>
		{:else}
			<input
				id="{prefijo}-{clave}"
				name="{prefijo}.{clave}"
				type={c.format === 'uri' ? 'url' : 'text'}
				pattern={lineal(c.pattern) ? undefined : patronHtml(c.pattern)}
				use:patronLineal={c.pattern}
				value={valor(clave, c)}
				required={obligatorio(clave)}
				class="mono"
			/>
		{/if}
		{#if c.description}<p class="ayuda">{c.description}</p>{/if}
	</div>
{/each}

<style>
	label small {
		font-weight: 400;
		color: var(--ink-3);
		margin-left: 6px;
	}

	textarea {
		width: 100%;
		resize: vertical;
	}

	.ayuda {
		margin: 5px 0 0;
		font-size: 12px;
		color: var(--ink-3);
	}

	.html-origen {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px;
		margin-bottom: 8px;
	}

	.html-origen input[type='url'] {
		flex: 1 1 240px;
		min-width: 0;
	}

	.derecho {
		display: flex;
		align-items: flex-start;
		gap: 8px;
		margin-bottom: 8px;
		font-weight: 400;
		font-size: 13px;
	}

	.derecho input {
		margin-top: 2px;
	}

	.html-origen .o {
		font-size: 12px;
		color: var(--ink-3);
	}

	.subir {
		font-weight: 400;
		font-size: 13px;
	}

	.subir input {
		display: block;
		margin-top: 4px;
		font-size: 12px;
	}

	.ayuda.mal {
		color: var(--crit);
	}

	.casilla {
		display: inline-flex;
		align-items: flex-start;
		gap: 8px;
		font-weight: 600;
		cursor: pointer;
	}

	.casilla input {
		margin-top: 3px;
	}
</style>

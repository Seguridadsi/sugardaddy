// SPDX-License-Identifier: AGPL-3.0-only
import { loadEnv } from 'vite';
import { defineConfig } from 'vitest/config';
import adapter from '@sveltejs/adapter-node';
import { sveltekit } from '@sveltejs/kit/vite';
import { sinGestor } from '@sugardaddy/estilo/sin-gestor';
import { empaquetados } from '@sugardaddy/estilo/empaquetados';

/*
 * `vite dev`: el .env de la app al entorno del proceso, sin pisar lo que ya
 * haya, que es lo que $env/dynamic/private daba en Kit 2 (#lib/server/entorno.ts).
 * Las pruebas no: cada spec pone lo suyo.
 */
function cargarEnv(command: string, mode: string) {
	if (command !== 'serve' || process.env.VITEST) return;
	for (const [k, v] of Object.entries(loadEnv(mode, process.cwd(), ''))) process.env[k] ??= v;
}

export default defineConfig(({ command, mode }) => {
	cargarEnv(command, mode);
	return {
		/*
		 * Varios vitest a la vez en el mismo árbol (herramientas/ci/vitest-consola.sh)
		 * compartían node_modules/.vite y, con la caché fría, se pisaban al renombrar
		 * la carpeta de dependencias optimizadas (ENOTEMPTY, un grupo entero en rojo).
		 * Ese guion da a cada proceso su carpeta en SD_VITE_CACHE.
		 */
		cacheDir: process.env.SD_VITE_CACHE || undefined,
		plugins: [
			/* Lo que Vite empaqueta dentro de build/, para el SBOM de la imagen (empaquetados.js). */
			empaquetados({ salida: 'empaquetados' }),
			sveltekit({
				/* Ningún campo de texto llama al gestor de contraseñas, salvo los que lo piden (sin-gestor.js). */
				preprocess: sinGestor(),
				compilerOptions: {
					runes: ({ filename }) =>
						filename.split(/[/\\]/).includes('node_modules') ? undefined : true
				},
				adapter: adapter(),
				/*
				 * La comprobación del Origin de los formularios se hace en hooks.server.ts
				 * (origen-formularios.ts), con la misma regla y el nombre público del nodo
				 * como única excepción: Kit solo admite una lista fija al construir.
				 */
				csrf: { trustedOrigins: ['*'] },
				/*
				 * Esta consola pinta texto que escribe el atacante (usuarios, comandos,
				 * URLs). Svelte lo escapa, nunca se usa {@html}, y si aun así se colara
				 * un script, la política no lo deja ejecutarse ni llamar a ningún sitio.
				 */
				csp: {
					mode: 'auto',
					directives: {
						'default-src': ['none'],
						'script-src': ['self'],
						'style-src': ['self', 'unsafe-inline'],
						'font-src': ['self'],
						'img-src': ['self', 'data:'],
						'connect-src': ['self'],
						/* Salir acaba en Microsoft para cerrar también allí, y form-action se aplica a toda la cadena de redirecciones. */
						'form-action': ['self', 'https://login.microsoftonline.com'],
						'frame-ancestors': ['none'],
						'base-uri': ['none'],
						'object-src': ['none']
					}
				}
			})
		],
		test: {
			expect: { requireAssertions: true },
			/* Los secretos que las pruebas necesitan y la máquina no tiene (src/pruebas-entorno.ts). */
			setupFiles: ['src/pruebas-entorno.ts'],
			environment: 'node',
			/*
			 * Tope holgado para todas las pruebas: las *-base esperan a Postgres y a
			 * temporizadores reales y, en un ejecutor cargado de la CI, las de 3-4 s
			 * en local rozaban los 5 s por defecto. Una prueba colgada falla igual.
			 */
			testTimeout: 30_000,
			/*
			 * Dos grupos. Los specs que usan la base se llaman *-base.spec.ts y
			 * comparten UN mismo Postgres (el de .env). Varios tocan filas de
			 * configuración globales —respuestas_config.activa, ajustes, salidas,
			 * listas—, que no se pueden aislar por prefijo porque prueban los mismos
			 * módulos reales; corriéndose en paralelo chocaban entre sí y daban fallos
			 * intermitentes. Esos van de uno en uno (cada spec limpia lo suyo antes y
			 * después, así que en serie no se pisan); el resto no toca la base y se
			 * reparte entre los procesos sin esperar a nadie. Un spec que use la base
			 * y no se llame *-base.spec.ts correría en paralelo con los demás y fallaría
			 * de forma intermitente: ponle el nombre. (Para iterar sobre un
			 * fichero suelto, `vitest run <ruta>` sigue siendo rápido.)
			 */
			projects: [
				{
					extends: true,
					test: {
						name: 'sin-base',
						include: ['src/**/*.spec.ts'],
						exclude: ['src/**/*-base.spec.ts', '**/node_modules/**'],
						fileParallelism: true
					}
				},
				{
					extends: true,
					test: {
						name: 'base',
						include: ['src/**/*-base.spec.ts'],
						fileParallelism: false,
						/* Los ganchos crean y borran bases enteras; con varios grupos a la
						 * vez (herramientas/ci/vitest-consola.sh) 10 s se quedan cortos. */
						hookTimeout: 60_000
					}
				}
			]
		}
	};
});

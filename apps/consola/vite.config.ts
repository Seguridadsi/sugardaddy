import { defineConfig } from 'vitest/config';
import adapter from '@sveltejs/adapter-node';
import { sveltekit } from '@sveltejs/kit/vite';
import { sinGestor } from '@sugardaddy/estilo/sin-gestor';
import { empaquetados } from '@sugardaddy/estilo/empaquetados';

export default defineConfig({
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
			 * La comprobación de origen de los formularios la hace hooks.server.ts
			 * (lib/server/csrf.ts), igual que SvelteKit salvo el ACS de SAML, que
			 * recibe el POST del proveedor de identidad desde su dominio.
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
		include: ['src/**/*.spec.ts'],
		environment: 'node',
		/*
		 * Los specs *-base comparten UN mismo Postgres (el de .env). Varios tocan
		 * filas de configuración globales —respuestas_config.activa, ajustes,
		 * salidas, listas—, que no se pueden aislar por prefijo porque prueban los
		 * mismos módulos reales; corriéndose en paralelo chocaban entre sí y daban
		 * fallos intermitentes. Se ejecutan los ficheros de uno en uno: cada spec
		 * limpia lo suyo antes y después, así que en serie no se pisan. (Para
		 * iterar sobre un fichero suelto, `vitest run <ruta>` sigue siendo rápido.)
		 */
		fileParallelism: false
	}
});

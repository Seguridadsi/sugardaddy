/*
 * Un cálculo caro que una pantalla enseña pero que no tiene que estar al segundo
 * (las propuestas de umbral de Incidentes, los horarios de Orígenes conocidos):
 * la pantalla lee el último resultado y nunca espera. Si ha caducado, se pide uno
 * nuevo en segundo plano, y solo uno a la vez aunque abran la pantalla diez personas.
 *
 * Antes se calculaban en cada carga sobre 7 o 30 días de eventos: con 128 000
 * eventos al día, 10–30 s por carga, y unas pocas cargas a la vez llenaban el pool
 * de la base y paraban toda la consola.
 *
 * La primera vez (y tras reiniciar) devuelve `inicial` mientras calcula.
 */
export type CalculoEnFondo<T> = {
	/* El último resultado; si ha caducado, lanza uno nuevo sin esperarlo. */
	leer: () => T;
	/* Espera al cálculo en curso o lanza uno (para las pruebas y para quien sí puede esperar). */
	actualizar: () => Promise<T>;
};

export function calculoEnFondo<T>(
	nombre: string,
	vidaMs: number,
	calcular: () => Promise<T>,
	inicial: T,
	reloj: () => number = Date.now
): CalculoEnFondo<T> {
	let valor = inicial;
	let hasta = 0;
	let enCurso: Promise<T> | null = null;
	const actualizar = () => {
		enCurso ??= calcular()
			.then((v) => {
				valor = v;
				hasta = reloj() + vidaMs;
				return v;
			})
			.catch((e) => {
				console.error(`[${nombre}]`, e);
				/* Un fallo no se reintenta en cada carga: espera un poco. */
				hasta = reloj() + Math.min(vidaMs, 60_000);
				return valor;
			})
			.finally(() => {
				enCurso = null;
			});
		return enCurso;
	};
	return {
		leer: () => {
			if (reloj() >= hasta) void actualizar();
			return valor;
		},
		actualizar
	};
}

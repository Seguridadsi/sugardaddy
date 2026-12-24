// SPDX-License-Identifier: AGPL-3.0-only
/*
 * Recuperación de acceso por la MÁQUINA del nodo (login local), para cuando
 * nadie puede entrar en la consola y no hay (o no sirve) una llave de emergencia
 * FIDO2. Solo lo puede ejecutar quien tiene acceso al servidor y a su base de
 * datos: ese acceso ES la autorización, igual que scripts/emergencia.mjs.
 *
 *   sudo docker compose --env-file .env --env-file versiones.env exec consola node scripts/clave.mjs listar
 *   sudo docker compose --env-file .env --env-file versiones.env exec consola node scripts/clave.mjs reset <usuario>
 *   sudo docker compose --env-file .env --env-file versiones.env exec consola node scripts/clave.mjs crear-admin <usuario> [nombre] [correo]
 *   sudo docker compose --env-file .env --env-file versiones.env exec consola node scripts/clave.mjs segundo-factor <usuario>
 *   sudo docker compose --env-file .env --env-file versiones.env exec consola node scripts/clave.mjs separacion-apagar
 *
 * separacion-apagar apaga la separación de credenciales del perfil bancario
 * (lib/server/banca.ts) desde la máquina, sin entrar en la consola (por ejemplo,
 * si nadie puede entrar como administrador): el acceso a la máquina es la
 * autorización, y queda en la auditoría como el resto. En la consola basta un
 * administrador (decisión de Kino del 2026-12-02).
 *
 * reset NO quita el segundo factor (passkeys, apps de autenticación): quien
 * tenga la contraseña nueva sigue necesitándolo. Si también se perdió, se quita
 * aparte con segundo-factor, que lo deja en la auditoría (crítico en el SIEM)
 * y cierra sus sesiones; el usuario da de alta uno nuevo al entrar.
 *
 * reset y crear-admin imprimen una contraseña de UN SOLO USO (aquí y solo aquí);
 * la consola obliga a cambiarla al entrar. No tocan los roles de nadie, así que
 * no pueden dejar el nodo sin administradores; crear-admin es justo para el caso
 * de que no quede ninguno. Todo queda en la auditoría como «máquina del nodo», y
 * sale al SIEM del cliente como auditoria.emergencia, crítico (salidas/auditoria.ts).
 */
import { randomBytes, randomUUID, scryptSync } from 'node:crypto';
import postgres from 'postgres';

/* Mismo formato que src/lib/server/auth/local.ts y scripts/preparar-base.mjs
 * (scrypt$N$r$p$sal$hash). Si cambia allí, cámbialo aquí: lo fija una prueba. */
function hashClaveLocal(clave) {
	const N = 1 << 15;
	const sal = randomBytes(16);
	const h = scryptSync(clave, sal, 32, { N, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
	return `scrypt$${N}$8$1$${sal.toString('base64')}$${h.toString('base64')}`;
}

/* Mismas reglas que local.ts: minúsculas, 3-32, empieza/acaba en letra o número. */
const norma = (u) =>
	String(u ?? '')
		.trim()
		.toLowerCase();
const usuarioValido = (u) => /^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]$/.test(norma(u));

function salir(mensaje, codigo = 1) {
	console.error(mensaje);
	process.exitCode = codigo;
}

function imprimirClave(usuario, clave) {
	const barra = '='.repeat(60);
	console.log(
		`\n${barra}\n  ACCESS RESTORED (local sign-in)\n` +
			`  Username:    ${usuario}\n  Password:  ${clave}\n` +
			`  Single use: the console will ask you to change it when you sign in.\n${barra}\n`
	);
}

/*
 * Lo mismo que hace la consola al restablecer (auth/local.ts restablecer y
 * auth/revocar-tokens.ts): cerrar sus sesiones, revocar sus tokens personales y
 * las cuentas de servicio de las que es propietario, rechazar lo que tenían
 * pendiente y dejar cada cosa en la auditoría. Recuperar la cuenta por la
 * máquina es justo echar a quien la tuviera: sin esto, sus tokens seguían
 * valiendo (auditoría C10). La condición es la de revocarTokensApiDeOid; si
 * cambia allí, cámbiala aquí. En Community las tablas de la API están vacías.
 */
async function echarDe(tx, id, motivo) {
	const oid = 'local:' + id;
	await tx`update sesiones set cerrada = now() where oid = ${oid} and cerrada is null`;
	const revocados = await tx`update tokens_api
		set revocado = now(), revocado_por = 'node machine', anterior_hash = null, anterior_hasta = null
		where revocado is null
			and (case when tipo = 'servicio' then coalesce(propietario_oid, creador_oid) else creador_oid end) = ${oid}
		returning id, nombre, tipo`;
	for (const t of revocados)
		await tx`insert into auditoria (quien, accion, detalle)
			values ('node machine', ${t.tipo === 'servicio' ? 'API service account revoked' : 'API token revoked'},
				${JSON.stringify({ id: t.id, nombre: t.nombre, motivo })}::text::jsonb)`;
	/* Sus fuentes de IOC (0088), como en auth/revocar-tokens.ts. Una base anterior no tiene la tabla. */
	const [{ hay }] = await tx`select to_regclass('fuentes_ioc') is not null as hay`;
	if (hay) {
		const fuentes = await tx`update fuentes_ioc
			set estado = 'revocada', revocado = now(), revocado_por = 'node machine'
			where revocado is null and creador_oid = ${oid}
			returning id, nombre`;
		for (const f of fuentes)
			await tx`insert into auditoria (quien, accion, detalle)
				values ('node machine', 'API service account for IOC source revoked',
					${JSON.stringify({ id: f.id, nombre: f.nombre, motivo })}::text::jsonb)`;
	}
	if (revocados.length) {
		const rechazadas = await tx`update peticiones_api
			set estado = 'rechazada', decidida = now(), decidida_por = 'node machine'
			where token_id in ${tx(revocados.map((t) => t.id))} and estado = 'pendiente'
			returning id, token_id`;
		for (const p of rechazadas)
			await tx`insert into auditoria (quien, accion, detalle)
				values ('node machine', 'API deployment request rejected',
					${JSON.stringify({ peticion: p.id, token: p.token_id, motivo: `token revoked: ${motivo}` })}::text::jsonb)`;
	}
	return revocados.length;
}

const [orden, arg2, arg3, arg4] = process.argv.slice(2);
const USO =
	'Usage:\n' +
	'  node scripts/clave.mjs listar\n' +
	'  node scripts/clave.mjs reset <username>\n' +
	'  node scripts/clave.mjs crear-admin <username> [name] [email]\n' +
	'  node scripts/clave.mjs segundo-factor <username>\n' +
	'  node scripts/clave.mjs separacion-apagar';

if (!process.env.DATABASE_URL) {
	salir('DATABASE_URL is missing from the environment.');
} else if (
	!['listar', 'reset', 'crear-admin', 'segundo-factor', 'separacion-apagar'].includes(orden)
) {
	salir(USO);
} else {
	const sql = postgres(process.env.DATABASE_URL, { max: 1, onnotice: () => {} });
	try {
		if (orden === 'listar') {
			const filas = await sql`select usuario, nombre, roles, debe_cambiar, bloqueado_hasta,
				ultimo_acceso from usuarios_locales order by usuario`;
			/* Mirar los usuarios desde la máquina ya es usar la vía de emergencia: se audita (crítico en el SIEM). */
			await sql`insert into auditoria (quien, accion, detalle)
				values ('node machine', 'local users listed from the machine', ${JSON.stringify({ usuarios: filas.length })}::text::jsonb)`;
			if (filas.length === 0) {
				console.log(
					'There are no local users. Create an admin: node scripts/clave.mjs crear-admin <username>'
				);
			} else {
				for (const f of filas) {
					/* postgres-js devuelve el jsonb `roles` como string JSON, no como array. */
					const roles = Array.isArray(f.roles) ? f.roles : JSON.parse(f.roles);
					const bloq =
						f.bloqueado_hasta && new Date(f.bloqueado_hasta) > new Date() ? ' [LOCKED]' : '';
					const cambia = f.debe_cambiar ? ' [must change password]' : '';
					console.log(`  ${f.usuario}  (${f.nombre})  roles: ${roles.join(', ')}${bloq}${cambia}`);
				}
			}
		} else if (orden === 'reset') {
			const usuario = norma(arg2);
			if (!usuario) {
				salir('The username is missing. ' + USO);
			} else {
				const clave = randomBytes(12).toString('base64url');
				const hecho = await sql.begin(async (tx) => {
					const filas = await tx`update usuarios_locales
						set clave_hash = ${hashClaveLocal(clave)}, debe_cambiar = true,
							intentos_fallidos = 0, bloqueado_hasta = null,
							intentos_segundo_factor = 0, segundo_factor_bloqueado_hasta = null
						where usuario = ${usuario} returning id, usuario`;
					if (filas.length === 0) return false;
					await echarDe(tx, filas[0].id, 'password reset from the machine');
					await tx`insert into auditoria (quien, accion, detalle)
						values ('node machine', 'local password reset from the machine', ${JSON.stringify({ usuario })}::text::jsonb)`;
					return true;
				});
				if (!hecho) {
					salir(
						`There is no local user "${usuario}". See which ones exist: node scripts/clave.mjs listar`
					);
				} else {
					imprimirClave(usuario, clave);
				}
			}
		} else if (orden === 'segundo-factor') {
			const usuario = norma(arg2);
			const [u] = usuario
				? await sql`select id from usuarios_locales where usuario = ${usuario}`
				: [];
			if (!u) {
				salir(
					`There is no local user "${usuario}". See which ones exist: node scripts/clave.mjs listar`
				);
			} else {
				await sql.begin(async (tx) => {
					await tx`delete from factores_usuario where usuario_id = ${u.id}`;
					await tx`delete from codigos_recuperacion_mfa where usuario_id = ${u.id}`;
					await echarDe(tx, u.id, 'two-factor reset from the machine');
					await tx`insert into auditoria (quien, accion, detalle)
						values ('node machine', 'two-factor reset from the machine', ${JSON.stringify({ usuario })}::text::jsonb)`;
				});
				console.log(
					`\nTwo-factor authentication removed for "${usuario}". They set it up again on their next sign-in.\n`
				);
			}
		} else if (orden === 'crear-admin') {
			const usuario = norma(arg2);
			if (!usuarioValido(usuario)) {
				salir(
					'A username has 3 to 32 characters: letters, digits, dot, hyphen or underscore, and starts and ends with a letter or digit.'
				);
			} else {
				const [existe] = await sql`select 1 from usuarios_locales where usuario = ${usuario}`;
				if (existe) {
					salir(
						`User "${usuario}" already exists. To give it a new password: node scripts/clave.mjs reset ${usuario}`
					);
				} else {
					const clave = randomBytes(12).toString('base64url');
					await sql`insert into usuarios_locales (id, usuario, nombre, correo, clave_hash, roles, debe_cambiar, creada_por)
						values (${randomUUID()}, ${usuario}, ${arg3?.trim() || 'Administrator'}, ${arg4?.trim() || `${usuario}@local`},
							${hashClaveLocal(clave)}, ${JSON.stringify(['admin'])}::text::jsonb, true, 'node machine')`;
					await sql`insert into auditoria (quien, accion, detalle)
						values ('node machine', 'local administrator created from the machine', ${JSON.stringify({ usuario })}::text::jsonb)`;
					imprimirClave(usuario, clave);
				}
			}
		} else if (orden === 'separacion-apagar') {
			/* Las claves de lib/server/banca.ts: CLAVE y CLAVE_APAGAR. */
			const valor = { activa: false, por: 'node machine', cuando: new Date().toISOString() };
			const antes = await sql.begin(async (tx) => {
				const [f] = await tx`select valor from ajustes where clave = 'separacion-credenciales'`;
				const v = typeof f?.valor === 'string' ? JSON.parse(f.valor) : f?.valor;
				await tx`insert into ajustes (clave, valor)
					values ('separacion-credenciales', ${JSON.stringify(valor)}::text::jsonb)
					on conflict (clave) do update set valor = excluded.valor`;
				/* Restos de la petición entre dos administradores, ya retirada (2026-12-02). */
				await tx`delete from ajustes where clave = 'separacion-credenciales.apagar'`;
				await tx`insert into auditoria (quien, accion, detalle)
					values ('node machine', 'credential role separation turned off from the machine', ${JSON.stringify({ estaba: v?.activa === true })}::text::jsonb)`;
				return v?.activa === true;
			});
			console.log(
				antes
					? '\nCredential role separation is now off. The console picks it up within a minute.\n'
					: '\nCredential role separation was already off.\n'
			);
		}
	} finally {
		await sql.end();
	}
}

-- El freno del segundo factor, aparte del de la contraseña (auditoría C04): columnas nuevas
-- con valor por defecto. Una consola anterior, tras una vuelta atrás, no las lee y sigue igual.
--> statement-breakpoint
ALTER TABLE "usuarios_locales" ADD COLUMN "intentos_segundo_factor" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "usuarios_locales" ADD COLUMN "segundo_factor_bloqueado_hasta" timestamp with time zone;

-- App móvil (docs/diseno/app-movil.md). Dos tablas nuevas, sin tocar las demás: una consola
-- anterior, tras una vuelta atrás, no las lee y sigue igual.
-- - codigos_movil: el QR lleva un código de un solo uso y de 5 minutos (solo su sha256), que la
--   app canjea por el token personal de la API.
-- - dispositivos_movil: los móviles emparejados, para mandarles el push de cada alerta; borrar
--   el token borra sus móviles, y en_central dice cuándo la central aceptó su huella.
--> statement-breakpoint
CREATE TABLE "codigos_movil" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"hash" text NOT NULL,
	"creador_oid" text NOT NULL,
	"creador_nombre" text NOT NULL,
	"creador_correo" text NOT NULL,
	"creador_roles" text[] NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL,
	"caduca" timestamp with time zone NOT NULL,
	"canjeado" timestamp with time zone,
	"dispositivo" text,
	"plataforma" text,
	"ip_canje" text,
	"token_id" uuid
);
--> statement-breakpoint
CREATE TABLE "dispositivos_movil" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"token_id" uuid NOT NULL,
	"plataforma" text NOT NULL,
	"push_token" text NOT NULL,
	"nombre" text NOT NULL,
	"severidad_minima" text DEFAULT 'high' NOT NULL,
	"etiqueta" text NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL,
	"ultimo_envio" timestamp with time zone,
	"fallos" integer DEFAULT 0 NOT NULL,
	"en_central" timestamp with time zone
);
--> statement-breakpoint
ALTER TABLE "codigos_movil" ADD CONSTRAINT "codigos_movil_token_id_tokens_api_id_fk" FOREIGN KEY ("token_id") REFERENCES "public"."tokens_api"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "dispositivos_movil" ADD CONSTRAINT "dispositivos_movil_token_id_tokens_api_id_fk" FOREIGN KEY ("token_id") REFERENCES "public"."tokens_api"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "codigos_movil_hash" ON "codigos_movil" USING btree ("hash");--> statement-breakpoint
CREATE INDEX "codigos_movil_creador" ON "codigos_movil" USING btree ("creador_oid","creado");--> statement-breakpoint
CREATE INDEX "codigos_movil_token" ON "codigos_movil" USING btree ("token_id");--> statement-breakpoint
CREATE UNIQUE INDEX "dispositivos_movil_push_token" ON "dispositivos_movil" USING btree ("push_token");--> statement-breakpoint
CREATE INDEX "dispositivos_movil_token" ON "dispositivos_movil" USING btree ("token_id");
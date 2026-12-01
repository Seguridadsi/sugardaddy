CREATE TABLE "fuentes_ioc" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"nombre" text NOT NULL,
	"estado" text DEFAULT 'rodaje' NOT NULL,
	"hash" text NOT NULL,
	"prefijo" text NOT NULL,
	"clave_firma" text NOT NULL,
	"redes" jsonb NOT NULL,
	"alcance" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"caducidad_max_dias" integer DEFAULT 7 NOT NULL,
	"tope_hora" integer DEFAULT 50 NOT NULL,
	"creador_oid" text NOT NULL,
	"creador_nombre" text NOT NULL,
	"creador_correo" text NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL,
	"caduca" timestamp with time zone NOT NULL,
	"ultimo_uso" timestamp with time zone,
	"ultima_ip" text,
	"revocado" timestamp with time zone,
	"revocado_por" text
);
--> statement-breakpoint
CREATE TABLE "fuentes_ioc_nonces" (
	"fuente" uuid NOT NULL,
	"nonce" text NOT NULL,
	"cuando" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "fuentes_ioc_nonces_fuente_nonce_pk" PRIMARY KEY("fuente","nonce")
);
--> statement-breakpoint
CREATE TABLE "iocs_recibidos" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"fuente" uuid NOT NULL,
	"clase" text NOT NULL,
	"valor" text NOT NULL,
	"estado" text NOT NULL,
	"codigo" text,
	"explicacion" text,
	"motivo" text,
	"referencia" text,
	"fase" text NOT NULL,
	"simulacion" jsonb,
	"ip" text,
	"recibido" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "fuentes_ioc_nonces" ADD CONSTRAINT "fuentes_ioc_nonces_fuente_fuentes_ioc_id_fk" FOREIGN KEY ("fuente") REFERENCES "public"."fuentes_ioc"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iocs_recibidos" ADD CONSTRAINT "iocs_recibidos_fuente_fuentes_ioc_id_fk" FOREIGN KEY ("fuente") REFERENCES "public"."fuentes_ioc"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "fuentes_ioc_hash" ON "fuentes_ioc" USING btree ("hash");--> statement-breakpoint
CREATE INDEX "fuentes_ioc_nonces_cuando" ON "fuentes_ioc_nonces" USING btree ("cuando");--> statement-breakpoint
CREATE INDEX "iocs_recibidos_fuente" ON "iocs_recibidos" USING btree ("fuente","recibido");
CREATE TABLE "autorizaciones_fuente" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"fuente" uuid NOT NULL,
	"propuesta" jsonb NOT NULL,
	"estado" text DEFAULT 'pendiente' NOT NULL,
	"pedida_oid" text NOT NULL,
	"pedida_por" text NOT NULL,
	"pedida" timestamp with time zone DEFAULT now() NOT NULL,
	"decidida_oid" text,
	"decidida_por" text,
	"decidida" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "ejecuciones_fuente" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"fuente" uuid NOT NULL,
	"recibido" uuid,
	"modulo" text NOT NULL,
	"clase" text NOT NULL,
	"objetivo" text NOT NULL,
	"nivel" text NOT NULL,
	"estado" text NOT NULL,
	"motivo" text,
	"caduca" timestamp with time zone,
	"decidida_por" text,
	"decidida" timestamp with time zone,
	"cuando" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "fuentes_ioc" ADD COLUMN "autorizada" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "fuentes_ioc" ADD COLUMN "congelada" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "fuentes_ioc" ADD COLUMN "motivo_congelada" text;--> statement-breakpoint
ALTER TABLE "autorizaciones_fuente" ADD CONSTRAINT "autorizaciones_fuente_fuente_fuentes_ioc_id_fk" FOREIGN KEY ("fuente") REFERENCES "public"."fuentes_ioc"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ejecuciones_fuente" ADD CONSTRAINT "ejecuciones_fuente_fuente_fuentes_ioc_id_fk" FOREIGN KEY ("fuente") REFERENCES "public"."fuentes_ioc"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ejecuciones_fuente" ADD CONSTRAINT "ejecuciones_fuente_recibido_iocs_recibidos_id_fk" FOREIGN KEY ("recibido") REFERENCES "public"."iocs_recibidos"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "autorizaciones_fuente_fuente" ON "autorizaciones_fuente" USING btree ("fuente","estado");--> statement-breakpoint
CREATE UNIQUE INDEX "autorizaciones_fuente_pendiente" ON "autorizaciones_fuente" USING btree ("fuente") WHERE "autorizaciones_fuente"."estado" = 'pendiente';--> statement-breakpoint
CREATE INDEX "ejecuciones_fuente_fuente" ON "ejecuciones_fuente" USING btree ("fuente","cuando");--> statement-breakpoint
CREATE INDEX "ejecuciones_fuente_objetivo" ON "ejecuciones_fuente" USING btree ("modulo","objetivo","estado");
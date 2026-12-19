CREATE TABLE "validacion_semanales" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"origen" uuid NOT NULL,
	"ultimo" uuid NOT NULL,
	"estado" text NOT NULL,
	"ensayo" jsonb NOT NULL,
	"huella" text NOT NULL,
	"pedida_oid" text NOT NULL,
	"pedida_por" text NOT NULL,
	"pedida" timestamp with time zone NOT NULL,
	"decidida_por" text,
	"decidida" timestamp with time zone,
	"proximo" timestamp with time zone,
	"comparado" uuid,
	"creado" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "validacion_semanales" ADD CONSTRAINT "validacion_semanales_origen_validacion_ejercicios_id_fk" FOREIGN KEY ("origen") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_semanales" ADD CONSTRAINT "validacion_semanales_ultimo_validacion_ejercicios_id_fk" FOREIGN KEY ("ultimo") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "validacion_semanales_estado" ON "validacion_semanales" USING btree ("estado");
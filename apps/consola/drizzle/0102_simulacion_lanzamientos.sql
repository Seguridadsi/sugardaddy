CREATE TABLE "validacion_evidencias_auto" (
	"ejercicio" uuid NOT NULL,
	"origen" text NOT NULL,
	"referencia" text NOT NULL,
	"tipo" text NOT NULL,
	"nombre" text NOT NULL,
	"hora" text NOT NULL,
	"base" jsonb NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "validacion_evidencias_auto_ejercicio_origen_referencia_pk" PRIMARY KEY("ejercicio","origen","referencia")
);
--> statement-breakpoint
CREATE TABLE "validacion_lanzamientos" (
	"ejercicio" uuid PRIMARY KEY NOT NULL,
	"estado" text NOT NULL,
	"ensayo" jsonb NOT NULL,
	"huella" text NOT NULL,
	"ensayado" timestamp with time zone NOT NULL,
	"ensayado_por" text NOT NULL,
	"pedida_oid" text,
	"pedida_por" text,
	"pedida" timestamp with time zone,
	"decidida_por" text,
	"decidida" timestamp with time zone,
	"simulacion" uuid,
	"marca" text,
	"desde" timestamp with time zone,
	"hasta" timestamp with time zone,
	"ip" text,
	"lecturas" jsonb DEFAULT '{}'::jsonb NOT NULL
);
--> statement-breakpoint
ALTER TABLE "validacion_evidencias_auto" ADD CONSTRAINT "validacion_evidencias_auto_ejercicio_validacion_ejercicios_id_fk" FOREIGN KEY ("ejercicio") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_lanzamientos" ADD CONSTRAINT "validacion_lanzamientos_ejercicio_validacion_ejercicios_id_fk" FOREIGN KEY ("ejercicio") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE cascade ON UPDATE no action;
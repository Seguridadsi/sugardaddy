CREATE TABLE "simulacion_grupos_intune" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"destino" text NOT NULL,
	"grupo" text NOT NULL,
	"grupo_nombre" text NOT NULL,
	"motivo" text NOT NULL,
	"estado" text NOT NULL,
	"pedida_oid" text NOT NULL,
	"pedida_por" text NOT NULL,
	"pedida" timestamp with time zone NOT NULL,
	"decidida_por" text,
	"decidida" timestamp with time zone,
	"caduca" timestamp with time zone
);
--> statement-breakpoint
CREATE TABLE "simulacion_intune" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"ejercicio" uuid NOT NULL,
	"grupo" uuid NOT NULL,
	"prueba" text NOT NULL,
	"huella" text NOT NULL,
	"equipo" text NOT NULL,
	"marca" text NOT NULL,
	"script" text,
	"estado" text NOT NULL,
	"lanzada_por" text NOT NULL,
	"lanzada" timestamp with time zone NOT NULL,
	"ejecutada" timestamp with time zone,
	"resultado" text,
	"limpiar_antes" timestamp with time zone NOT NULL,
	"limpieza_por" text,
	"limpieza" timestamp with time zone,
	"limpiada" timestamp with time zone,
	"error" text,
	CONSTRAINT "simulacion_intune_marca_unique" UNIQUE("marca")
);
--> statement-breakpoint
ALTER TABLE "simulacion_grupos_intune" ADD CONSTRAINT "simulacion_grupos_intune_destino_destinos_id_fk" FOREIGN KEY ("destino") REFERENCES "public"."destinos"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "simulacion_intune" ADD CONSTRAINT "simulacion_intune_ejercicio_validacion_ejercicios_id_fk" FOREIGN KEY ("ejercicio") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "simulacion_intune" ADD CONSTRAINT "simulacion_intune_grupo_simulacion_grupos_intune_id_fk" FOREIGN KEY ("grupo") REFERENCES "public"."simulacion_grupos_intune"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "simulacion_grupos_intune_vivo" ON "simulacion_grupos_intune" USING btree ("destino","grupo") WHERE "simulacion_grupos_intune"."estado" in ('pendiente', 'aprobado');--> statement-breakpoint
CREATE INDEX "simulacion_intune_ejercicio" ON "simulacion_intune" USING btree ("ejercicio");
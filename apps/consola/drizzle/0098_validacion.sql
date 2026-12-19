CREATE TABLE "validacion_atomic" (
	"campana" uuid NOT NULL,
	"hora" text NOT NULL,
	"tecnica" text NOT NULL,
	"numero" text NOT NULL,
	"nombre" text NOT NULL,
	"equipo" text NOT NULL,
	"guid" text NOT NULL,
	"salida" text NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "validacion_atomic_campana_guid_equipo_hora_pk" PRIMARY KEY("campana","guid","equipo","hora")
);
--> statement-breakpoint
CREATE TABLE "validacion_caldera" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"campana" uuid NOT NULL,
	"operacion" jsonb NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "validacion_campanas" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"nombre" text NOT NULL,
	"quien" text NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "validacion_ejercicios" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"campana" uuid,
	"anterior" uuid,
	"version" text NOT NULL,
	"entorno" text NOT NULL,
	"equipo" text NOT NULL,
	"inicio" text NOT NULL,
	"plan" jsonb,
	"cambio" text,
	"etapas" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"quien" text NOT NULL,
	"creado" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "validacion_evidencias" (
	"ejercicio" uuid NOT NULL,
	"indice" smallint NOT NULL,
	"estado" text NOT NULL,
	"referencia" text NOT NULL,
	"hora" text NOT NULL,
	"importada" boolean DEFAULT false NOT NULL,
	"origen" text,
	"faltan" jsonb,
	"quien" text NOT NULL,
	"cuando" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "validacion_evidencias_ejercicio_indice_pk" PRIMARY KEY("ejercicio","indice")
);
--> statement-breakpoint
CREATE TABLE "validacion_hallazgos" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"ejercicio" uuid NOT NULL,
	"fila" smallint NOT NULL,
	"objeto" text NOT NULL,
	"causa" text NOT NULL,
	"recomendacion" text NOT NULL,
	"responsable" text NOT NULL,
	"fecha" text NOT NULL,
	"estado" text NOT NULL,
	"repeticion" uuid,
	"motivo" text,
	"creado" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "validacion_perfiles" (
	"ficha" text NOT NULL,
	"entorno" text NOT NULL,
	"perfil" jsonb NOT NULL,
	"cambiado" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "validacion_perfiles_ficha_entorno_pk" PRIMARY KEY("ficha","entorno")
);
--> statement-breakpoint
ALTER TABLE "validacion_atomic" ADD CONSTRAINT "validacion_atomic_campana_validacion_campanas_id_fk" FOREIGN KEY ("campana") REFERENCES "public"."validacion_campanas"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_caldera" ADD CONSTRAINT "validacion_caldera_campana_validacion_campanas_id_fk" FOREIGN KEY ("campana") REFERENCES "public"."validacion_campanas"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_ejercicios" ADD CONSTRAINT "validacion_ejercicios_campana_validacion_campanas_id_fk" FOREIGN KEY ("campana") REFERENCES "public"."validacion_campanas"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_ejercicios" ADD CONSTRAINT "validacion_ejercicios_anterior_validacion_ejercicios_id_fk" FOREIGN KEY ("anterior") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_evidencias" ADD CONSTRAINT "validacion_evidencias_ejercicio_validacion_ejercicios_id_fk" FOREIGN KEY ("ejercicio") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_hallazgos" ADD CONSTRAINT "validacion_hallazgos_ejercicio_validacion_ejercicios_id_fk" FOREIGN KEY ("ejercicio") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "validacion_hallazgos" ADD CONSTRAINT "validacion_hallazgos_repeticion_validacion_ejercicios_id_fk" FOREIGN KEY ("repeticion") REFERENCES "public"."validacion_ejercicios"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "validacion_caldera_campana" ON "validacion_caldera" USING btree ("campana");--> statement-breakpoint
CREATE INDEX "validacion_ejercicios_campana" ON "validacion_ejercicios" USING btree ("campana");--> statement-breakpoint
CREATE UNIQUE INDEX "validacion_ejercicios_anterior" ON "validacion_ejercicios" USING btree ("anterior");--> statement-breakpoint
CREATE UNIQUE INDEX "validacion_hallazgos_fila" ON "validacion_hallazgos" USING btree ("ejercicio","fila");
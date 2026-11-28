-- El canario y los procesos (docs/diseno/salud.md): la última comprobación de punta a punta
-- de cada trampa, la marca de sus eventos (fuera de la lista salvo que se pidan) y los
-- trabajos del sensor en cada muestra. Todo nuevo o con valor por defecto: una consola
-- anterior, tras una vuelta atrás, no los lee y sigue igual. En eventos, ADD COLUMN con
-- DEFAULT constante no reescribe la tabla.
CREATE TABLE "canario" (
	"trampa" text PRIMARY KEY NOT NULL,
	"cuando" timestamp with time zone NOT NULL,
	"clave" text NOT NULL,
	"texto" text NOT NULL,
	"fallos" integer DEFAULT 0 NOT NULL,
	"ultimo_ok" timestamp with time zone,
	"segundos" integer
);
--> statement-breakpoint
ALTER TABLE "eventos" ADD COLUMN "canario" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "salud_muestras" ADD COLUMN "procesos" jsonb;--> statement-breakpoint
ALTER TABLE "canario" ADD CONSTRAINT "canario_trampa_trampas_id_fk" FOREIGN KEY ("trampa") REFERENCES "public"."trampas"("id") ON DELETE cascade ON UPDATE no action;
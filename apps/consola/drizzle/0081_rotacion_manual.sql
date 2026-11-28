-- Rotación de las colocaciones de pasos a mano (D7, docs/diseno/inventario-colocaciones.md):
-- una trampa puede tener a la vez su baliza vigente y otra «nueva» (acuñada para sustituirla,
-- sin confirmar) o «anterior» (sustituida, en su gracia hasta retirar_el). La única por
-- trampa pasa a ser la vigente (rotacion IS NULL). La colocación nueva guarda sus pasos, la
-- gracia del token anterior y quién confirmó el cambio. Una consola anterior, tras una vuelta
-- atrás, ve las dos balizas de una trampa a mitad de rotación: reconoce los dos tokens, y su
-- ficha puede enseñar cualquiera de las dos.
DROP INDEX "balizas_trampa";--> statement-breakpoint
ALTER TABLE "balizas" ADD COLUMN "rotacion" text;--> statement-breakpoint
ALTER TABLE "balizas" ADD COLUMN "retirar_el" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "colocaciones" ADD COLUMN "pasos" jsonb;--> statement-breakpoint
ALTER TABLE "colocaciones" ADD COLUMN "gracia_hasta" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "colocaciones" ADD COLUMN "confirmada_por" text;--> statement-breakpoint
CREATE UNIQUE INDEX "balizas_trampa_rotacion" ON "balizas" USING btree ("trampa","rotacion") WHERE "balizas"."rotacion" IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX "balizas_trampa" ON "balizas" USING btree ("trampa") WHERE "balizas"."rotacion" IS NULL;--> statement-breakpoint
ALTER TABLE "balizas" ADD CONSTRAINT "balizas_rotacion" CHECK ("balizas"."rotacion" IS NULL OR "balizas"."rotacion" IN ('nueva','anterior'));
ALTER TABLE "eventos" ADD COLUMN "atacante_clase" text;--> statement-breakpoint
ALTER TABLE "eventos" ADD COLUMN "atacante" text;--> statement-breakpoint
CREATE INDEX "eventos_atacante_ia" ON "eventos" USING btree ("atacante","cuando") WHERE "eventos"."atacante_clase" = 'ia';
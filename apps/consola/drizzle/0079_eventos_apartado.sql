ALTER TABLE "eventos" ADD COLUMN "apartado" text;--> statement-breakpoint
-- Lo de antes: el triaje que dejó el propio nodo al apartarlo (origenes.ts) dice por qué.
UPDATE "eventos" SET "apartado" = CASE "triaje"."quien" WHEN 'modo pentest' THEN 'pentest' ELSE 'conocido' END
FROM "triaje"
WHERE "triaje"."evento" = "eventos"."id"
	AND "triaje"."quien" IN ('modo pentest', 'origen conocido')
	AND "eventos"."apartado" IS NULL;

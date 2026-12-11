CREATE TABLE "origenes_propuestas_descartadas" (
	"ip" text NOT NULL,
	"dia" integer NOT NULL,
	"hora" integer NOT NULL,
	"quien" text NOT NULL,
	"cuando" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "origenes_propuestas_descartadas_ip_dia_hora_pk" PRIMARY KEY("ip","dia","hora")
);
--> statement-breakpoint
INSERT INTO "origenes_propuestas_descartadas" ("ip", "dia", "hora", "quien")
SELECT split_part(k, '|', 1), split_part(k, '|', 2)::int, split_part(k, '|', 3)::int, 'migrated'
FROM "ajustes", jsonb_array_elements_text("valor") AS k
WHERE "clave" = 'origenes_descartados' AND jsonb_typeof("valor") = 'array' AND k ~ '^[^|]+\|[1-7]\|[0-9]{1,2}$'
ON CONFLICT DO NOTHING;

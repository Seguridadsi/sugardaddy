CREATE TABLE "infraestructura_atacante" (
	"evento" uuid NOT NULL,
	"clase" text NOT NULL,
	"campo" text NOT NULL,
	"valor" text NOT NULL,
	"host" text,
	"huella" text,
	"ip" text,
	"cuando" timestamp with time zone NOT NULL,
	CONSTRAINT "infraestructura_atacante_evento_clase_valor_pk" PRIMARY KEY("evento","clase","valor")
);
--> statement-breakpoint
ALTER TABLE "infraestructura_atacante" ADD CONSTRAINT "infraestructura_atacante_evento_eventos_id_fk" FOREIGN KEY ("evento") REFERENCES "public"."eventos"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "infraestructura_atacante_ip" ON "infraestructura_atacante" USING btree ("ip","cuando");--> statement-breakpoint
CREATE INDEX "infraestructura_atacante_host" ON "infraestructura_atacante" USING btree ("host");--> statement-breakpoint
CREATE INDEX "infraestructura_atacante_huella" ON "infraestructura_atacante" USING btree ("huella");
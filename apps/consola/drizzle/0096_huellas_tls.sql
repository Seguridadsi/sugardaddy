CREATE TABLE "huellas_tls" (
	"ja4" text NOT NULL,
	"ip" text NOT NULL,
	"primera" timestamp with time zone NOT NULL,
	"ultima" timestamp with time zone NOT NULL,
	"eventos" integer DEFAULT 1 NOT NULL,
	CONSTRAINT "huellas_tls_ja4_ip_pk" PRIMARY KEY("ja4","ip")
);
--> statement-breakpoint
CREATE INDEX "huellas_tls_ip" ON "huellas_tls" USING btree ("ip");--> statement-breakpoint
CREATE INDEX "huellas_tls_ultima" ON "huellas_tls" USING btree ("ultima");
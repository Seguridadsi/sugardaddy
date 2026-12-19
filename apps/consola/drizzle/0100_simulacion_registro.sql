CREATE TABLE "simulacion_registro" (
	"ejercicio" uuid NOT NULL,
	"n" integer NOT NULL,
	"accion_id" uuid NOT NULL,
	"recibido" timestamp with time zone DEFAULT now() NOT NULL,
	"accion" jsonb NOT NULL,
	"hash_anterior" text DEFAULT '' NOT NULL,
	"hash" text DEFAULT '' NOT NULL,
	CONSTRAINT "simulacion_registro_ejercicio_n_pk" PRIMARY KEY("ejercicio","n")
);
--> statement-breakpoint
CREATE UNIQUE INDEX "simulacion_registro_accion" ON "simulacion_registro" USING btree ("ejercicio","accion_id");--> statement-breakpoint
-- Registro exacto de la simulación (docs/diseno/simulacion-registro.md). Como la auditoría
-- (0061): la cadena la pone la base, para que cualquier INSERT entre encadenado. Una cadena
-- por ejercicio, para que su exportación se compruebe sola. La canónica:
-- jsonb_build_array(ejercicio, n, recibido en UTC con ms, accion)::text, y
-- hash = SHA-256(hash_anterior || canónica) en hex (auditoria_hash). Génesis: 64 ceros.
CREATE FUNCTION simulacion_registro_canonica(p_ejercicio uuid, p_n integer, p_recibido timestamptz, p_accion jsonb)
RETURNS text LANGUAGE sql STABLE PARALLEL SAFE AS $$
	SELECT jsonb_build_array(
		p_ejercicio,
		p_n,
		to_char(p_recibido AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
		p_accion
	)::text
$$;
--> statement-breakpoint
-- Lo que mande quien inserta en n, recibido, hash_anterior y hash no cuenta. El cerrojo del
-- ejercicio hace que sus filas se encadenen de una en una.
CREATE FUNCTION simulacion_registro_encadenar() RETURNS trigger
LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
	u record;
BEGIN
	PERFORM pg_advisory_xact_lock(hashtextextended('simulacion_registro:' || NEW.ejercicio::text, 0));
	SELECT n, hash INTO u FROM simulacion_registro WHERE ejercicio = NEW.ejercicio ORDER BY n DESC LIMIT 1;
	NEW.n := coalesce(u.n, 0) + 1;
	NEW.recibido := date_trunc('milliseconds', now());
	NEW.hash_anterior := coalesce(u.hash, repeat('0', 64));
	NEW.hash := auditoria_hash(NEW.hash_anterior,
		simulacion_registro_canonica(NEW.ejercicio, NEW.n, NEW.recibido, NEW.accion));
	RETURN NEW;
END $$;
--> statement-breakpoint
CREATE TRIGGER simulacion_registro_encadenar BEFORE INSERT ON simulacion_registro
	FOR EACH ROW EXECUTE FUNCTION simulacion_registro_encadenar();
--> statement-breakpoint
-- Nada se cambia ni se borra: ni el dueño de la tabla (auditoria_solo_crece salta para todos;
-- el rol de la purga de la auditoría no borra aquí, no hay purga del registro).
CREATE TRIGGER simulacion_registro_solo_crece BEFORE UPDATE OR DELETE ON simulacion_registro
	FOR EACH ROW EXECUTE FUNCTION auditoria_solo_crece();
--> statement-breakpoint
CREATE TRIGGER simulacion_registro_sin_truncate BEFORE TRUNCATE ON simulacion_registro
	FOR EACH STATEMENT EXECUTE FUNCTION auditoria_solo_crece();
--> statement-breakpoint
REVOKE UPDATE, DELETE, TRUNCATE ON simulacion_registro FROM PUBLIC, CURRENT_USER;

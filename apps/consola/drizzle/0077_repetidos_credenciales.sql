-- Lo que la 0072 dejó como repetido porque el evento lleva credenciales: la fila guardada
-- en eventos las tiene en claro (guardada antes de enmascararlas, o con una lista de campos
-- más corta) y la copia de la cuarentena, enmascaradas (B-09). KEBAPS: 34.478 de rdp (el
-- hash NTLMv2) y mysql. La misma regla que sensor.ts (igualesSalvoCadena): sin hashAnterior,
-- todo idéntico; dentro del detalle, un texto casa también con su máscara (la misma función
-- que credenciales-protegidas.ts, mascara) y un valor que no es texto con «[encrypted]».
-- Cualquier otra diferencia sigue contando. Nada se borra: solo cambia la clase.
-- La línea se lee como JSON sin fallar nunca: con un \u0000 (que jsonb no admite) se quita
-- de las dos, igual; una que ni así sea JSON se queda como está.
CREATE OR REPLACE FUNCTION pg_temp.sd_jsonb_cred(t text) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
	RETURN t::jsonb;
EXCEPTION WHEN others THEN
	BEGIN
		RETURN replace(t, '\u0000', '')::jsonb;
	EXCEPTION WHEN others THEN
		RETURN NULL;
	END;
END
$$;--> statement-breakpoint
-- credenciales-protegidas.ts, mascara: por caracteres (no bytes), la primera, asteriscos
-- (hasta 12, con «…» si había más) y las dos últimas; con menos de 8, todo asteriscos.
CREATE OR REPLACE FUNCTION pg_temp.sd_mascara(v text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
	SELECT CASE
		WHEN char_length(v) = 0 THEN ''
		WHEN char_length(v) < 8 THEN repeat('*', char_length(v))
		ELSE left(v, 1) || repeat('*', least(char_length(v) - 3, 12))
			|| CASE WHEN char_length(v) - 3 > 12 THEN '…' ELSE '' END || right(v, 2)
	END
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION pg_temp.sd_iguales(a jsonb, b jsonb, nivel int DEFAULT 0) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
	k text;
	i int;
BEGIN
	-- Si el detalle desborda el límite, se conserva como repetido para revisarlo.
	IF nivel > 32 THEN
		RETURN false;
	END IF;
	IF a IS NULL OR b IS NULL THEN
		RETURN a IS NULL AND b IS NULL;
	END IF;
	IF a = b THEN
		RETURN true;
	END IF;
	IF jsonb_typeof(a) = 'string' AND jsonb_typeof(b) = 'string' THEN
		RETURN pg_temp.sd_mascara(a #>> '{}') = (b #>> '{}') OR pg_temp.sd_mascara(b #>> '{}') = (a #>> '{}');
	END IF;
	IF (b = '"[encrypted]"'::jsonb AND jsonb_typeof(a) IN ('array', 'object') AND a NOT IN ('[]'::jsonb, '{}'::jsonb))
		OR (a = '"[encrypted]"'::jsonb AND jsonb_typeof(b) IN ('array', 'object') AND b NOT IN ('[]'::jsonb, '{}'::jsonb)) THEN
		RETURN true;
	END IF;
	IF jsonb_typeof(a) = 'array' AND jsonb_typeof(b) = 'array' THEN
		IF jsonb_array_length(a) <> jsonb_array_length(b) THEN
			RETURN false;
		END IF;
		FOR i IN 0 .. jsonb_array_length(a) - 1 LOOP
			IF NOT pg_temp.sd_iguales(a -> i, b -> i, nivel + 1) THEN
				RETURN false;
			END IF;
		END LOOP;
		RETURN true;
	END IF;
	IF jsonb_typeof(a) = 'object' AND jsonb_typeof(b) = 'object' THEN
		IF ARRAY(SELECT jsonb_object_keys(a) ORDER BY 1) <> ARRAY(SELECT jsonb_object_keys(b) ORDER BY 1) THEN
			RETURN false;
		END IF;
		FOR k IN SELECT jsonb_object_keys(a) LOOP
			IF NOT pg_temp.sd_iguales(a -> k, b -> k, nivel + 1) THEN
				RETURN false;
			END IF;
		END LOOP;
		RETURN true;
	END IF;
	RETURN false;
END
$$;--> statement-breakpoint
WITH repetidos AS (
	SELECT q."id", q."sensor", pg_temp.sd_jsonb_cred(q."linea") AS j
	FROM "cuarentena" q
	WHERE q."motivo" = 'repeats an event already received' AND NOT q."duplicado" AND q."linea" <> ''
), conid AS (
	SELECT r."id", r."sensor", r.j,
		CASE WHEN (r.j ->> 'id') ~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
			THEN (r.j ->> 'id')::uuid END AS evento
	FROM repetidos r
	WHERE jsonb_typeof(r.j) = 'object'
), pares AS (
	SELECT x."id", x.j AS q, pg_temp.sd_jsonb_cred(e."linea") AS e
	FROM conid x
	JOIN "eventos" e ON e."id" = x.evento AND e."sensor" = x."sensor"
)
UPDATE "cuarentena" c
SET "duplicado" = true, "motivo" = 'repeats an event already received, only its place in the chain differs'
FROM pares p
WHERE c."id" = p."id"
	AND jsonb_typeof(p.e) = 'object'
	AND (p.e - 'hashAnterior' - 'detalle') = (p.q - 'hashAnterior' - 'detalle')
	AND pg_temp.sd_iguales(p.e -> 'detalle', p.q -> 'detalle');

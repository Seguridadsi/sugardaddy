CREATE TABLE "incidentes_origen" (
	"por" text NOT NULL,
	"valor" text NOT NULL,
	"eventos" integer DEFAULT 0 NOT NULL,
	"trampas" text[] DEFAULT '{}'::text[] NOT NULL,
	"sensores" text[] DEFAULT '{}'::text[] NOT NULL,
	"primera" timestamp with time zone,
	"ultima" timestamp with time zone,
	"rango" smallint DEFAULT 0 NOT NULL,
	"alerta" text,
	"retenido_ms" bigint DEFAULT 0 NOT NULL,
	"bytes_enviados" bigint DEFAULT 0 NOT NULL,
	"sucio" boolean DEFAULT false NOT NULL,
	CONSTRAINT "incidentes_origen_por_valor_pk" PRIMARY KEY("por","valor")
);
--> statement-breakpoint
CREATE INDEX "incidentes_origen_sucio" ON "incidentes_origen" USING btree ("por","valor") WHERE "incidentes_origen"."sucio";--> statement-breakpoint
-- El resumen por origen de Incidentes (incidentes.ts). Cuenta lo mismo que contaba la
-- consulta antigua sobre eventos: ni pruebas ni escáneres. Un evento nuevo se suma aquí
-- mismo; uno que cambia o se borra marca su origen como sucio, y la tarea
-- «incidentes-resumen» lo recalcula con sd_recalcular_incidente().
CREATE OR REPLACE FUNCTION sd_rango_severidad(s text) RETURNS smallint LANGUAGE sql IMMUTABLE AS $$
	SELECT (CASE s WHEN 'critica' THEN 3 WHEN 'alta' THEN 2 WHEN 'media' THEN 1 ELSE 0 END)::smallint
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION sd_incidentes_suma() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	INSERT INTO incidentes_origen AS o
		(por, valor, eventos, trampas, sensores, primera, ultima, rango, alerta, retenido_ms, bytes_enviados)
	SELECT x.por, x.valor, count(*)::int, array_agg(DISTINCT x.trampa), array_agg(DISTINCT x.sensor),
		min(x.cuando), max(x.cuando), max(sd_rango_severidad(x.severidad)), max(x.alerta),
		coalesce(sum(x.retenido_ms), 0), coalesce(sum(x.bytes_enviados), 0)
	FROM (
		SELECT 'ip' AS por, n.ip AS valor, n.* FROM nuevos n
		WHERE n.ip IS NOT NULL AND NOT n.prueba AND n.escaner IS NULL
		UNION ALL
		SELECT 'usuario', n.usuario, n.* FROM nuevos n
		WHERE n.usuario IS NOT NULL AND NOT n.prueba AND n.escaner IS NULL
	) x
	GROUP BY x.por, x.valor
	ON CONFLICT (por, valor) DO UPDATE SET
		eventos = o.eventos + excluded.eventos,
		trampas = ARRAY(SELECT DISTINCT t FROM unnest(o.trampas || excluded.trampas) t ORDER BY t),
		sensores = ARRAY(SELECT DISTINCT t FROM unnest(o.sensores || excluded.sensores) t ORDER BY t),
		primera = least(o.primera, excluded.primera),
		ultima = greatest(o.ultima, excluded.ultima),
		rango = greatest(o.rango, excluded.rango),
		alerta = greatest(o.alerta, excluded.alerta),
		retenido_ms = o.retenido_ms + excluded.retenido_ms,
		bytes_enviados = o.bytes_enviados + excluded.bytes_enviados;
	RETURN NULL;
END
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION sd_incidentes_ensucia() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	-- Lo que se borra, o cambia algo que cuenta, resta YA lo que sumaba (eventos, retenido,
	-- bytes: así el recuento siempre es exacto) y deja su origen sucio para que la tarea
	-- recalcule lo que no se puede restar (trampas, peor severidad, fechas). Un origen que
	-- se queda sin eventos se va. Lo nuevo de un cambio se suma como un evento nuevo.
	CREATE TEMP TABLE IF NOT EXISTS sd_quitados (LIKE eventos INCLUDING DEFAULTS) ON COMMIT DROP;
	TRUNCATE sd_quitados;
	IF TG_OP = 'DELETE' THEN
		INSERT INTO sd_quitados SELECT * FROM viejos;
	ELSE
		INSERT INTO sd_quitados
		SELECT v.* FROM viejos v JOIN nuevos n ON n.id = v.id
		WHERE (v.prueba, v.escaner, v.alerta, v.severidad, v.ip, v.usuario, v.trampa, v.sensor,
				v.cuando, v.retenido_ms, v.bytes_enviados)
			IS DISTINCT FROM (n.prueba, n.escaner, n.alerta, n.severidad, n.ip, n.usuario, n.trampa,
				n.sensor, n.cuando, n.retenido_ms, n.bytes_enviados);
	END IF;
	WITH q AS (
		SELECT y.por, y.valor, count(*)::int AS n, coalesce(sum(y.ret), 0) AS ret, coalesce(sum(y.bytes), 0) AS bytes
		FROM (
			SELECT 'ip' AS por, v.ip AS valor, v.retenido_ms AS ret, v.bytes_enviados AS bytes FROM sd_quitados v
			WHERE v.ip IS NOT NULL AND NOT v.prueba AND v.escaner IS NULL
			UNION ALL
			SELECT 'usuario', v.usuario, v.retenido_ms, v.bytes_enviados FROM sd_quitados v
			WHERE v.usuario IS NOT NULL AND NOT v.prueba AND v.escaner IS NULL
		) y
		GROUP BY y.por, y.valor
	)
	UPDATE incidentes_origen o
	SET eventos = o.eventos - q.n, retenido_ms = o.retenido_ms - q.ret,
		bytes_enviados = o.bytes_enviados - q.bytes, sucio = true
	FROM q WHERE o.por = q.por AND o.valor = q.valor;
	IF TG_OP = 'UPDATE' THEN
		INSERT INTO incidentes_origen AS o
			(por, valor, eventos, trampas, sensores, primera, ultima, rango, alerta, retenido_ms, bytes_enviados)
		SELECT x.por, x.valor, count(*)::int, array_agg(DISTINCT x.trampa), array_agg(DISTINCT x.sensor),
			min(x.cuando), max(x.cuando), max(sd_rango_severidad(x.severidad)), max(x.alerta),
			coalesce(sum(x.retenido_ms), 0), coalesce(sum(x.bytes_enviados), 0)
		FROM (
			SELECT 'ip' AS por, n.ip AS valor, n.* FROM nuevos n JOIN sd_quitados v ON v.id = n.id
			WHERE n.ip IS NOT NULL AND NOT n.prueba AND n.escaner IS NULL
			UNION ALL
			SELECT 'usuario', n.usuario, n.* FROM nuevos n JOIN sd_quitados v ON v.id = n.id
			WHERE n.usuario IS NOT NULL AND NOT n.prueba AND n.escaner IS NULL
		) x
		GROUP BY x.por, x.valor
		ON CONFLICT (por, valor) DO UPDATE SET
			eventos = o.eventos + excluded.eventos,
			trampas = ARRAY(SELECT DISTINCT t FROM unnest(o.trampas || excluded.trampas) t ORDER BY t),
			sensores = ARRAY(SELECT DISTINCT t FROM unnest(o.sensores || excluded.sensores) t ORDER BY t),
			primera = least(o.primera, excluded.primera),
			ultima = greatest(o.ultima, excluded.ultima),
			rango = greatest(o.rango, excluded.rango),
			alerta = greatest(o.alerta, excluded.alerta),
			retenido_ms = o.retenido_ms + excluded.retenido_ms,
			bytes_enviados = o.bytes_enviados + excluded.bytes_enviados;
	END IF;
	DELETE FROM incidentes_origen o
	USING (
		SELECT DISTINCT 'ip' AS por, v.ip AS valor FROM sd_quitados v WHERE v.ip IS NOT NULL
		UNION SELECT DISTINCT 'usuario', v.usuario FROM sd_quitados v WHERE v.usuario IS NOT NULL
	) y
	WHERE o.por = y.por AND o.valor = y.valor AND o.eventos <= 0;
	RETURN NULL;
END
$$;--> statement-breakpoint
CREATE OR REPLACE FUNCTION sd_incidentes_vacia() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	TRUNCATE incidentes_origen;
	RETURN NULL;
END
$$;--> statement-breakpoint
CREATE TRIGGER eventos_incidentes_suma AFTER INSERT ON eventos
	REFERENCING NEW TABLE AS nuevos FOR EACH STATEMENT EXECUTE FUNCTION sd_incidentes_suma();--> statement-breakpoint
CREATE TRIGGER eventos_incidentes_cambia AFTER UPDATE ON eventos
	REFERENCING OLD TABLE AS viejos NEW TABLE AS nuevos FOR EACH STATEMENT EXECUTE FUNCTION sd_incidentes_ensucia();--> statement-breakpoint
CREATE TRIGGER eventos_incidentes_borra AFTER DELETE ON eventos
	REFERENCING OLD TABLE AS viejos FOR EACH STATEMENT EXECUTE FUNCTION sd_incidentes_ensucia();--> statement-breakpoint
CREATE TRIGGER eventos_incidentes_vacia AFTER TRUNCATE ON eventos
	FOR EACH STATEMENT EXECUTE FUNCTION sd_incidentes_vacia();--> statement-breakpoint
-- Recalcula un origen desde sus eventos (por los índices eventos_ip y eventos_usuario).
-- Sin eventos que cuenten, su fila se va.
CREATE OR REPLACE FUNCTION sd_recalcular_incidente(p text, v text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE r record;
BEGIN
	IF p = 'ip' THEN
		SELECT count(*)::int AS n, array_agg(DISTINCT e.trampa ORDER BY e.trampa) AS trampas,
			array_agg(DISTINCT e.sensor ORDER BY e.sensor) AS sensores, min(e.cuando) AS primera,
			max(e.cuando) AS ultima, coalesce(max(sd_rango_severidad(e.severidad)), 0) AS rango,
			max(e.alerta) AS alerta, coalesce(sum(e.retenido_ms), 0) AS ret,
			coalesce(sum(e.bytes_enviados), 0) AS bytes
		INTO r FROM eventos e WHERE e.ip = v AND NOT e.prueba AND e.escaner IS NULL;
	ELSE
		SELECT count(*)::int AS n, array_agg(DISTINCT e.trampa ORDER BY e.trampa) AS trampas,
			array_agg(DISTINCT e.sensor ORDER BY e.sensor) AS sensores, min(e.cuando) AS primera,
			max(e.cuando) AS ultima, coalesce(max(sd_rango_severidad(e.severidad)), 0) AS rango,
			max(e.alerta) AS alerta, coalesce(sum(e.retenido_ms), 0) AS ret,
			coalesce(sum(e.bytes_enviados), 0) AS bytes
		INTO r FROM eventos e WHERE e.usuario = v AND NOT e.prueba AND e.escaner IS NULL;
	END IF;
	IF r.n = 0 THEN
		DELETE FROM incidentes_origen WHERE por = p AND valor = v;
	ELSE
		UPDATE incidentes_origen SET eventos = r.n, trampas = r.trampas, sensores = r.sensores,
			primera = r.primera, ultima = r.ultima, rango = r.rango, alerta = r.alerta,
			retenido_ms = r.ret, bytes_enviados = r.bytes, sucio = false
		WHERE por = p AND valor = v;
	END IF;
END
$$;--> statement-breakpoint
-- Lo que ya hay: una sola pasada por la tabla de eventos, al actualizar.
INSERT INTO incidentes_origen
	(por, valor, eventos, trampas, sensores, primera, ultima, rango, alerta, retenido_ms, bytes_enviados)
SELECT x.por, x.valor, count(*)::int, array_agg(DISTINCT x.trampa ORDER BY x.trampa),
	array_agg(DISTINCT x.sensor ORDER BY x.sensor), min(x.cuando), max(x.cuando),
	max(sd_rango_severidad(x.severidad)), max(x.alerta), coalesce(sum(x.retenido_ms), 0),
	coalesce(sum(x.bytes_enviados), 0)
FROM (
	SELECT 'ip' AS por, e.ip AS valor, e.trampa, e.sensor, e.cuando, e.severidad, e.alerta, e.retenido_ms, e.bytes_enviados
	FROM eventos e WHERE e.ip IS NOT NULL AND NOT e.prueba AND e.escaner IS NULL
	UNION ALL
	SELECT 'usuario', e.usuario, e.trampa, e.sensor, e.cuando, e.severidad, e.alerta, e.retenido_ms, e.bytes_enviados
	FROM eventos e WHERE e.usuario IS NOT NULL AND NOT e.prueba AND e.escaner IS NULL
) x
GROUP BY x.por, x.valor;
--> statement-breakpoint
-- Las ventanas por fecha (Inicio, Trampas, mapa…) sin leer la tabla: el índice de
-- «cuando» lleva dentro las columnas que agrupan. Las filas de eventos llevan la línea
-- cruda, y en un disco lento leerlas era lo que tardaba (un día: 137 MB contra 9).
DROP INDEX IF EXISTS "eventos_cuando";--> statement-breakpoint
CREATE INDEX "eventos_cuando" ON "eventos" USING btree ("cuando")
	INCLUDE ("severidad", "ip", "trampa", "escaner", "canario", "prueba");

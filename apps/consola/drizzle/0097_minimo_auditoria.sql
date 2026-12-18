CREATE OR REPLACE FUNCTION auditoria_purgar(p_antes timestamptz) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
	n bigint;
	h text;
	filas integer;
BEGIN
	-- El mismo mínimo de 365 días que en conservacion.ts, también si se llama directamente.
	IF p_antes IS NULL THEN
		RETURN 0;
	END IF;
	p_antes := least(p_antes, now() - interval '8760 hours');
	SELECT min(id) - 1 INTO n FROM auditoria WHERE cuando >= p_antes;
	IF n IS NULL THEN
		SELECT max(id) INTO n FROM auditoria;
	END IF;
	IF n IS NULL THEN
		RETURN 0;
	END IF;
	SELECT hash INTO h FROM auditoria WHERE id <= n ORDER BY id DESC LIMIT 1;
	IF h IS NULL THEN
		RETURN 0;
	END IF;
	DELETE FROM auditoria WHERE id <= n;
	GET DIAGNOSTICS filas = ROW_COUNT;
	DELETE FROM auditoria_sellos WHERE hasta <= n;
	INSERT INTO auditoria (quien, accion, detalle)
		VALUES ('retention', 'audit log purged',
			jsonb_build_object('hasta', n, 'hash', h, 'filas', filas, 'antesDe', p_antes));
	RETURN filas;
END $$;

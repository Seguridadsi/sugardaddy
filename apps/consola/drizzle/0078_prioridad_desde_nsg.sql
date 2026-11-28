-- El conector «bloquear-ip-azure» de antes guardaba la prioridad reservada como
-- «prioridadDesde». Pasa a «prioridad» (si no había ya una) y el parámetro antiguo
-- se quita: el código ya no lo lee.
UPDATE "respuestas_config"
SET "parametros" = CASE
		WHEN "parametros" ? 'prioridad' THEN "parametros" - 'prioridadDesde'
		ELSE ("parametros" - 'prioridadDesde') || jsonb_build_object('prioridad', "parametros" -> 'prioridadDesde')
	END
WHERE "modulo" = 'bloquear-ip-azure' AND "parametros" ? 'prioridadDesde';

-- Contrato de eventos v1 en Sentinel, Elastic y Graylog (D9): las salidas que
-- ya existían siguen con su formato de antes (columnas, ECS con lo interno
-- bajo sugardaddy.*, campos GELF de siempre). Sin esto, al editar una el
-- formulario propondría «v1» y las búsquedas del cliente dejarían de valer.
-- Como 0068 con el webhook.
UPDATE "salidas"
SET "configuracion" = "configuracion" || '{"contrato":"antiguo"}'::jsonb
WHERE "tipo" IN ('sentinel', 'elastic-ecs', 'graylog-gelf') AND NOT ("configuracion" ? 'contrato');

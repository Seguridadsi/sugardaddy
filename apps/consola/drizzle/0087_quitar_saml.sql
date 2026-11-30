-- La entrada SAML 2.0 se retira (Kino, 2026-11-27): menos superficie (firma XML)
-- para algo que ningún cliente ha pedido. Un nodo que la tenía configurada pierde
-- esa entrada: se borra su ajuste y se cierran las sesiones abiertas con ella. Le
-- quedan el login local, su Entra, su OIDC y la entrada de emergencia.
DELETE FROM "ajustes" WHERE "clave" = 'saml_propio';--> statement-breakpoint
UPDATE "sesiones" SET "cerrada" = now() WHERE "cerrada" IS NULL AND "oid" LIKE 'saml:%';

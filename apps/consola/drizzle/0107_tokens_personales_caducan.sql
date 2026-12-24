-- Los tokens personales ya no pueden ser «Never» (auditoría 2026-11-26, ZC-5): los
-- que siguen vivos sin caducidad caducan dentro de 365 días, la opción más larga.
UPDATE "tokens_api" SET "caduca" = now() + interval '365 days' WHERE "caduca" IS NULL AND "revocado" IS NULL AND "tipo" = 'personal';

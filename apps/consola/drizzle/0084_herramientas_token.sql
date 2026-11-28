-- Alcance por herramienta (D8, lib/server/api/herramientas.ts): un token puede llevar la
-- lista de herramientas del MCP (y sus rutas de /api/v1) a las que llega, dentro de su
-- alcance. Nula: todas las de su alcance, como hasta ahora. Una consola anterior, tras una
-- vuelta atrás, no conoce la columna: un token con lista le valdría para todo su alcance
-- (se avisa en la nota de la versión).
ALTER TABLE "tokens_api" ADD COLUMN "herramientas" jsonb;
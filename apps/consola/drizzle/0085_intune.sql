-- La conexión de Intune de un destino tenant (docs/diseno/intune.md): columna nueva y nula,
-- aparte de la de Microsoft 365 (otra aplicación de Entra, otro secreto). Una consola anterior,
-- tras una vuelta atrás, no la lee y sigue igual.
--> statement-breakpoint
ALTER TABLE "destinos" ADD COLUMN "conexion_intune" jsonb;

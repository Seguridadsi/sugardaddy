-- Ningún actuador actúa sin una respuesta que el cliente haya definido (2026-12-20).
-- La lista dinámica (EDL) que leen los firewalls nace APAGADA: no activa nada nuevo a nadie.
-- Si el nodo ya servía entradas (lista negra o Tor), se anota que quedó en pausa hasta que
-- el cliente la encienda desde Lists → Firewall feed, y la consola se lo dice.
INSERT INTO "ajustes" ("clave", "valor")
SELECT 'respuesta-edl',
	jsonb_build_object(
		'activa', false,
		'pausadaPorRegla',
		(EXISTS (SELECT 1 FROM "listas" WHERE "lista" = 'negra')
			OR COALESCE((SELECT ("valor"->>'edl')::boolean FROM "ajustes" WHERE "clave" = 'tor-uso'), false))
	)
ON CONFLICT ("clave") DO NOTHING;
--> statement-breakpoint
INSERT INTO "auditoria" ("quien", "accion", "detalle")
SELECT 'console', 'Firewall feed (EDL) paused until the customer defines the response', '{}'::jsonb
WHERE EXISTS (SELECT 1 FROM "ajustes" WHERE "clave" = 'respuesta-edl' AND ("valor"->>'pausadaPorRegla')::boolean);

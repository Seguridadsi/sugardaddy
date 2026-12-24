// SPDX-License-Identifier: AGPL-3.0-only

package main

// Espacios de nombre de los eventos del registro. Todo lo que el adaptador
// mapea a una acción del contrato va por aquí: así el manifiesto solo lista
// estas constantes y no hay cadenas sueltas repartidas por el código.
const (
	// Descubrimiento: alguien mira qué hay, sin usar ningún modelo.
	evDiscovery = "ia.discovery"

	// Recorrido de rutas en la URL ("/api/../../etc/passwd"): un intento de
	// leer ficheros del servidor, no un simple vistazo.
	evTraversal = "ia.traversal"

	// Uso del modelo (LLMjacking): chat, generación y embeddings.
	evChat     = "ia.chat"
	evGenerate = "ia.generate"
	evEmbed    = "ia.embed"

	// Autenticación: una clave probada (ia.auth) y la configurada acertada
	// (ia.auth.ok).
	evAuth   = "ia.auth"
	evAuthOK = "ia.auth.ok"

	// Gestión de modelos: la vía de los CVE de Ollama (recorrido de rutas en
	// pull, push, create y blobs) y del robo o plantado de modelos.
	evPull   = "ia.model.pull"
	evPush   = "ia.model.push"
	evCreate = "ia.model.create"
	evDelete = "ia.model.delete"
	evCopy   = "ia.model.copy"
	evBlob   = "ia.model.blob"
	// HEAD /api/blobs/<digest>: solo pregunta si el blob existe (lo primero
	// que hace `ollama create`); no sube nada.
	evBlobCheck = "ia.model.blob.check"

	// Idea 2 («Se acabó el saldo», saldo.go): el error de saldo tras unos
	// usos, y guardar o probar una conexión con clave o endpoint propios.
	evLLMQuota    = "ia.llm.quota"
	evLLMSettings = "ia.llm.settings"
	evLLMTest     = "ia.llm.test"

	// Idea 5 (primera instalación abierta, alta.go): crear la primera cuenta
	// de administrador (el sufijo .console.takeover lo busca la consola para
	// «mismo operador»: no cambiarlo), un alta denegada y la entrada con la
	// cuenta creada.
	evTakeover     = "ia.console.takeover"
	evSetupDenied  = "ia.setup.denied"
	evConsoleLogin = "ia.console.login"

	// Avisos del propio registro y de los topes.
	evRechazos    = "ia.session.rechazos"
	evLogOmitidos = "ia.log.omitidos"
	evLogTope     = "ia.log.tope"
	evLogError    = "ia.log.error"
)

// motivos de gravedad (campo "grave"): por qué una petición es un ataque.
const (
	graveLlmjacking  = "unauthorized use of the model (LLMjacking)"
	graveTraversal   = "name or digest with path traversal (Ollama CVE)"
	graveAjeno       = "model from a foreign registry (CVE-2024-37032 route)"
	gravePull        = "model download from a registry"
	gravePush        = "model upload to an external registry"
	gravePushReg     = "model upload to a registry"
	graveCreate      = "creation or modification of a model"
	graveCopy        = "copy of an installed model"
	graveDelete      = "deletion of an installed model"
	graveBlob        = "upload of a model blob"
	graveBlobCheck   = "checks whether a model blob exists (before uploading it)"
	graveRoboClave   = "AI provider key tried against the API (key theft)"
	graveClave       = "key tried against the API"
	graveClaveBuena  = "matches the API's configured key"
	graveHerramienta = "asks for tool calls (automated agent)"
)

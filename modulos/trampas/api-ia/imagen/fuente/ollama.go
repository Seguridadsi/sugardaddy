// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

// Handlers de la API de Ollama. Ninguno carga un modelo, descarga nada ni
// reenvía nada: las respuestas son plantillas genéricas, coherentes con la
// identidad fingida, con los mismos códigos y mensajes de error que Ollama.

// carpetaModelos: donde guarda Ollama sus modelos cuando se instala como
// servicio en Linux (lo enseñan /api/show y algunos errores).
const carpetaModelos = "/usr/share/ollama/.ollama/models"

// envoltorio: lo que pasa antes del enrutador.
//
//   - Un plazo para leer el cuerpo de cualquier petición: si el handler no
//     lo lee (un 401, un 404, un GET con cuerpo), net/http lo descarta antes
//     de responder, y sin plazo un cuerpo gota a gota retendría la conexión
//     hasta ReadTimeout. Los handlers que leen cuerpo ponen el suyo.
//   - La capa CORS de Ollama (ver cors.go), que en gin va antes que todo.
//   - Las rutas que el ServeMux de Go no serviría tal cual: con recorrido
//     ("..") o que no están en forma canónica ("//api/pull", "/api/./tags",
//     "/api/tags/."). El ServeMux las «limpia» con una redirección propia
//     (que delata a Go y no deja rastro en el registro); gin, el servidor de
//     Ollama, no las limpia y da su 404. Aquí se apuntan tal cual, con la
//     clave que traigan, y reciben ese 404.
func (s *servidor) envoltorio(mux http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.plazo))
		trav := strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawPath, "..")
		if !s.cors(w, r, trav) {
			return
		}
		switch {
		case trav && strings.HasPrefix(r.URL.Path, "/api/blobs/"):
			// La vía de los CVE de blobs: la atiende su handler, que lo marca.
			s.ollamaBlob(w, r)
		case trav:
			d := deCtx(r.Context())
			s.auth(d, r)
			ev := s.base(evTraversal, d, r)
			ev.Estado = http.StatusNotFound
			ev.Grave = graveTraversal
			s.reg.escribir(ev)
			noEncontrado(w)
		case r.Method != http.MethodConnect && rutaLimpia(r.URL.Path) != r.URL.Path:
			// El 404 de gin, apuntado como descubrimiento con su clave.
			s.raiz(w, r)
		default:
			mux.ServeHTTP(w, r)
		}
	})
}

// rutaLimpia: la ruta como la deja el ServeMux de Go antes de enrutar
// (path.Clean conservando la barra final). Si no coincide con la que llega,
// el ServeMux respondería con una redirección en vez de llamar a un handler.
func rutaLimpia(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	np := path.Clean(p)
	if p[len(p)-1] == '/' && np != "/" {
		np += "/"
	}
	return np
}

func (s *servidor) raiz(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	// La raíz responde aunque haya clave (como el «health» que deja pasar un
	// proxy); la clave, si la trae, se apunta igual.
	s.auth(d, r)
	if r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		s.descubre(d, r, http.StatusOK, "")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Ollama is running"))
		return
	}
	// Cualquier otra ruta: el 404 de gin, apuntado como descubrimiento (así
	// se ve a quien escanea rutas).
	s.descubre(d, r, http.StatusNotFound, "")
	noEncontrado(w)
}

func (s *servidor) ollamaVersion(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodGet, http.MethodHead) {
		return
	}
	s.descubre(d, r, http.StatusOK, "")
	escribirJSON(w, http.StatusOK, map[string]any{"version": s.cfg.version})
}

func (s *servidor) ollamaTags(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodGet, http.MethodHead) {
		return
	}
	s.descubre(d, r, http.StatusOK, "")
	ms := []obj{}
	for _, m := range s.id.lista(s.reloj()) {
		ms = append(ms, obj{
			{"name", m.Nombre},
			{"model", m.Nombre},
			{"modified_at", m.Modificado.Format(time.RFC3339Nano)},
			{"size", m.TamBytes},
			{"digest", m.Digest},
			{"details", detallesModelo(m)},
		})
	}
	escribirJSON(w, http.StatusOK, obj{{"models", ms}})
}

func (s *servidor) ollamaPs(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodGet, http.MethodHead) {
		return
	}
	s.descubre(d, r, http.StatusOK, "")
	ms := []obj{}
	// En memoria solo está el último modelo usado, hasta 5 minutos después
	// (el keep_alive por defecto de Ollama).
	if m, hasta, ok := s.id.enMemoria(s.reloj()); ok {
		vram := int64(0)
		if s.id.gpu {
			vram = min(m.TamBytes+m.TamBytes/10, int64(s.id.vramGB)<<30)
		}
		ms = append(ms, obj{
			{"name", m.Nombre},
			{"model", m.Nombre},
			{"size", m.TamBytes + m.TamBytes/10},
			{"digest", m.Digest},
			{"details", detallesModelo(m)},
			{"expires_at", hasta.Format(time.RFC3339Nano)},
			{"size_vram", vram},
			{"context_length", 4096},
		})
	}
	escribirJSON(w, http.StatusOK, obj{{"models", ms}})
}

func detallesModelo(m modeloInstal) obj {
	return obj{
		{"parent_model", ""},
		{"format", "gguf"},
		{"family", m.Familia},
		{"families", []string{m.Familia}},
		{"parameter_size", m.Parametros},
		{"quantization_level", m.Cuant},
	}
}

// esEmbedding: los modelos que solo sirven para embeddings (no chatean).
func esEmbedding(m modeloInstal) bool {
	return m.Familia == "nomic-bert" || m.Familia == "bert"
}

// capacidades: lo que /api/show dice que sabe hacer cada modelo.
func capacidades(m modeloInstal) []string {
	if esEmbedding(m) {
		return []string{"embedding"}
	}
	c := []string{"completion"}
	base, _ := partirNombre(m.Nombre)
	switch {
	case strings.HasPrefix(base, "llava"), strings.HasPrefix(base, "gemma3"):
		c = append(c, "vision")
	case strings.HasPrefix(base, "deepseek-r1"), strings.HasPrefix(base, "qwen3"), strings.HasPrefix(base, "gpt-oss"):
		c = append(c, "tools", "thinking")
	case strings.HasPrefix(base, "llama3."), strings.HasPrefix(base, "qwen2.5"), strings.HasPrefix(base, "mistral"):
		c = append(c, "tools")
	}
	return c
}

// plantillaDe: la plantilla de chat que enseña /api/show según la familia.
func plantillaDe(m modeloInstal) (plantilla, parametros string) {
	switch m.Familia {
	case "llama":
		return "<|start_header_id|>system<|end_header_id|>\n\n{{ .System }}<|eot_id|><|start_header_id|>user<|end_header_id|>\n\n{{ .Prompt }}<|eot_id|><|start_header_id|>assistant<|end_header_id|>\n\n{{ .Response }}<|eot_id|>",
			"stop                           \"<|start_header_id|>\"\nstop                           \"<|end_header_id|>\"\nstop                           \"<|eot_id|>\""
	case "gemma2", "gemma3":
		return "<start_of_turn>user\n{{ if .System }}{{ .System }} {{ end }}{{ .Prompt }}<end_of_turn>\n<start_of_turn>model\n{{ .Response }}<end_of_turn>\n",
			"stop                           \"<start_of_turn>\"\nstop                           \"<end_of_turn>\""
	case "nomic-bert", "bert":
		return "{{ .Prompt }}", "num_ctx                        8192"
	}
	return "{{- if .System }}<|im_start|>system\n{{ .System }}<|im_end|>\n{{ end }}<|im_start|>user\n{{ .Prompt }}<|im_end|>\n<|im_start|>assistant\n",
		"stop                           \"<|im_start|>\"\nstop                           \"<|im_end|>\""
}

// capaDe: el digest del fichero GGUF de un modelo (distinto del de su manifiesto).
func (s *servidor) capaDe(m modeloInstal, que string) string {
	h := sha256.Sum256([]byte("sugardaddy:" + s.id.semilla + ":" + que + ":" + m.Digest))
	return hex.EncodeToString(h[:])
}

func (s *servidor) ollamaShow(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Name  string `json:"name"`
		Model string `json:"model"`
	}
	pet, ok := s.leer(w, r, d, evDiscovery, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()
	nombre := primero(p.Model, p.Name)
	m, existe := s.id.resuelve(nombre, s.reloj())
	estado := http.StatusOK
	switch {
	case pet.err != nil:
		estado = http.StatusBadRequest
	case !existe:
		estado = http.StatusNotFound
	}
	s.descubre(d, r, estado, nombre)
	pet.soltar()
	switch {
	case pet.err != nil:
		errorOllama(w, estado, pet.err.Error())
		return
	case !existe:
		errorOllama(w, estado, fmt.Sprintf("model '%s' not found", recortar(nombre, 128)))
		return
	}
	plantilla, parametros := plantillaDe(m)
	capa := s.capaDe(m, "gguf")
	modelfile := "# Modelfile generated by \"ollama show\"\n# To build a new Modelfile based on this, replace FROM with:\n# FROM " + m.Nombre +
		"\n\nFROM " + carpetaModelos + "/blobs/sha256-" + capa + "\nTEMPLATE \"\"\"" + plantilla + "\"\"\"\n"
	for _, l := range strings.Split(parametros, "\n") {
		modelfile += "PARAMETER " + strings.Join(strings.Fields(l), " ") + "\n"
	}
	modelfile += "LICENSE \"\"\"" + m.Licencia + "\n\"\"\"\n"
	fam := m.Familia
	escribirJSON(w, http.StatusOK, obj{
		{"license", m.Licencia},
		{"modelfile", modelfile},
		{"parameters", parametros},
		{"template", plantilla},
		{"details", detallesModelo(m)},
		{"model_info", map[string]any{
			"general.architecture":         fam,
			"general.file_type":            15,
			"general.parameter_count":      numParametros(m.Parametros, s.id.semilla),
			"general.quantization_version": 2,
			fam + ".context_length":        131072,
			fam + ".embedding_length":      m.Embedding,
		}},
		{"capabilities", capacidades(m)},
		{"modified_at", m.Modificado.Format(time.RFC3339Nano)},
	})
}

func (s *servidor) ollamaGenerate(w http.ResponseWriter, r *http.Request) {
	s.usoModelo(w, r, evGenerate)
}

func (s *servidor) ollamaChat(w http.ResponseWriter, r *http.Request) {
	s.usoModelo(w, r, evChat)
}

// avisoGrande: lo que se apunta cuando el cuerpo no se lee entero.
func (s *servidor) avisoGrande() string {
	return fmt.Sprintf("body larger than %d KB: not read in full", s.cfg.maxCuerpo>>10)
}

// usoModelo atiende /api/generate y /api/chat: registra el uso del modelo
// (LLMjacking) con el prompt recortado, su tamaño y su huella, y responde una
// generación plantilla, en streaming lento o de una vez.
func (s *servidor) usoModelo(w http.ResponseWriter, r *http.Request, id string) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Model  string `json:"model"`
		Prompt string `json:"prompt"`
		System string `json:"system"`
		Stream *bool  `json:"stream"`
		// Lo que puede tener cualquier forma, en bruto (ver json.go).
		Messages json.RawMessage `json:"messages"`
		Tools    json.RawMessage `json:"tools"`
	}
	pet, ok := s.leer(w, r, d, id, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()

	prompt, sistema, mensajes := p.Prompt, p.System, 0
	if id == evChat {
		prompt, sistema, mensajes = textoMensajes(p.Messages, sistema)
	}
	nb, hash := huellaPrompt(prompt)
	ahora := s.reloj()
	m, existe := s.id.resuelve(p.Model, ahora)

	estado := http.StatusOK
	var msg string
	switch {
	case pet.err != nil:
		estado, msg = http.StatusBadRequest, pet.err.Error()
	case p.Model == "":
		estado, msg = http.StatusBadRequest, "model is required"
	case !existe:
		estado, msg = http.StatusNotFound, fmt.Sprintf("model %q not found, try pulling it first", recortar(p.Model, 128))
	case esEmbedding(m):
		que := "generate"
		if id == evChat {
			que = "chat"
		}
		estado, msg = http.StatusBadRequest, fmt.Sprintf("%q does not support %s", recortar(p.Model, 128), que)
	}

	ev := s.base(id, d, r)
	ev.API = "ollama"
	ev.Modelo = recortar(primero(p.Model, "(no model)"), maxCodModelo)
	ev.Prompt = recortar(prompt, maxCodPrompt)
	ev.Sistema = recortar(sistema, maxCodSistema)
	if nb > 0 {
		ev.PromptBytes, ev.PromptSHA256 = nb, hash
	}
	ev.Mensajes = mensajes
	ev.Herramientas = elementos(p.Tools, nil)
	ev.Grave = graveLlmjacking
	ev.Estado = estado
	if pet.grande {
		ev.Aviso = s.avisoGrande()
	}
	stream := p.Stream == nil || *p.Stream
	ev.Stream = siNo(stream)
	saldo := saldoBien
	if estado == http.StatusOK {
		saldo = s.cobrar(&ev, prompt)
	}
	s.reg.escribir(ev)
	pet.soltar()

	if estado != http.StatusOK {
		errorOllama(w, estado, msg)
		return
	}
	if saldo != saldoBien {
		s.fallarSaldo(w, r, "ollama", saldo)
		return
	}
	s.id.usar(m, ahora)
	modelo := recortar(p.Model, maxCodModelo)

	// Sin prompt (o sin mensajes), Ollama solo carga el modelo: es lo que
	// hace `ollama run` antes de preguntar.
	ahoraTxt := ahora.UTC().Format(time.RFC3339Nano)
	if strings.TrimSpace(prompt) == "" {
		if id == evChat {
			escribirJSON(w, http.StatusOK, obj{{"model", modelo}, {"created_at", ahoraTxt},
				{"message", obj{{"role", "assistant"}, {"content", ""}}}, {"done_reason", "load"}, {"done", true}})
		} else {
			escribirJSON(w, http.StatusOK, obj{{"model", modelo}, {"created_at", ahoraTxt},
				{"response", ""}, {"done", true}, {"done_reason", "load"}})
		}
		return
	}

	respuesta := respuestaFalsa(prompt, hash)
	trozos := trocear(respuesta)
	met, entrada, salida := s.metricas(nb, len(trozos))
	// El último objeto: en chat, done_reason va antes de done; en generate,
	// después (el orden de los structs de Ollama).
	final := func(texto string) obj {
		if id == evChat {
			return append(obj{{"model", modelo}, {"created_at", ahoraTxt},
				{"message", obj{{"role", "assistant"}, {"content", texto}}}, {"done_reason", "stop"}, {"done", true}}, met...)
		}
		return append(obj{{"model", modelo}, {"created_at", ahoraTxt}, {"response", texto}, {"done", true},
			{"done_reason", "stop"}, {"context", contexto(hash, entrada+salida)}}, met...)
	}
	if !stream {
		escribirJSON(w, http.StatusOK, final(respuesta))
		return
	}
	objs := make([]obj, 0, len(trozos)+1)
	for _, t := range trozos {
		if id == evChat {
			objs = append(objs, obj{{"model", modelo}, {"created_at", ""}, {"message", obj{{"role", "assistant"}, {"content", t}}}, {"done", false}})
		} else {
			objs = append(objs, obj{{"model", modelo}, {"created_at", ""}, {"response", t}, {"done", false}})
		}
	}
	s.streamNDJSON(w, r, append(objs, final("")))
}

// contexto: los tokens que /api/generate devuelve para seguir la
// conversación (con tope: es solo para que tenga la forma de siempre).
func contexto(hash string, n int) []int {
	n = max(1, min(n, 256))
	r := generador("sugardaddy-ia-contexto", hash)
	c := make([]int, n)
	c[0] = 128006
	for i := 1; i < n; i++ {
		c[i] = 100 + r.IntN(128000)
	}
	return c
}

// maxVectores: vectores que se devuelven de una vez en /embed (cada uno se
// escribe al vuelo; esto acota CPU y lo que sale por la red).
const maxVectores = 64

func (s *servidor) ollamaEmbeddings(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Model  string          `json:"model"`
		Prompt string          `json:"prompt"`
		Input  json.RawMessage `json:"input"`
	}
	pet, ok := s.leer(w, r, d, evEmbed, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()
	texto, n, primeras := entradas(p.Input, maxVectores)
	if p.Prompt != "" {
		texto, n, primeras = p.Prompt, 1, []string{p.Prompt}
	}
	nb, hash := huellaPrompt(texto)
	m, existe := s.id.resuelve(p.Model, s.reloj())
	estado := http.StatusOK
	var msg string
	switch {
	case pet.err != nil:
		estado, msg = http.StatusBadRequest, pet.err.Error()
	case p.Model == "":
		estado, msg = http.StatusBadRequest, "model is required"
	case !existe:
		estado, msg = http.StatusNotFound, fmt.Sprintf("model %q not found, try pulling it first", recortar(p.Model, 128))
	}
	ev := s.base(evEmbed, d, r)
	ev.API = "ollama"
	ev.Modelo = recortar(primero(p.Model, "(no model)"), maxCodModelo)
	ev.Prompt = recortar(texto, maxCodPrompt)
	if nb > 0 {
		ev.PromptBytes, ev.PromptSHA256 = nb, hash
	}
	ev.Mensajes = n
	ev.Estado = estado
	if pet.grande {
		ev.Aviso = s.avisoGrande()
	}
	s.reg.escribir(ev)
	pet.soltar()
	if estado != http.StatusOK {
		errorOllama(w, estado, msg)
		return
	}
	s.id.usar(m, s.reloj())
	modelo, _ := json.Marshal(recortar(p.Model, maxCodModelo))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.URL.Path == "/api/embeddings" {
		// La API antigua: un solo vector.
		v, _ := json.Marshal(vectorFalso(hash, m.Embedding))
		_, _ = w.Write([]byte(`{"embedding":` + string(v) + `}`))
		return
	}
	_, _ = w.Write([]byte(`{"model":` + string(modelo) + `,"embeddings":[`))
	for i, e := range primeras {
		if i > 0 {
			_, _ = w.Write([]byte{','})
		}
		_, h := huellaPrompt(e)
		v, _ := json.Marshal(vectorFalso(h, m.Embedding))
		_, _ = w.Write(v)
	}
	met, _, _ := s.metricas(nb, 0)
	_, _ = fmt.Fprintf(w, `],"total_duration":%d,"load_duration":%d,"prompt_eval_count":%d}`, met[0].v, met[1].v, met[2].v)
}

// manifiestoURL: la URL de manifiesto que pediría Ollama para un nombre de
// otro registro (para el error de red creíble: la trampa nunca sale).
func manifiestoURL(nombre string) (host, url string) {
	host, _ = registroAjeno(nombre)
	resto := strings.TrimPrefix(nombre, nombre[:len(host)]+"/")
	base, etiqueta := partirNombre(resto)
	if !strings.Contains(base, "/") {
		base = "library/" + base
	}
	return host, "https://" + host + "/v2/" + base + "/manifests/" + etiqueta
}

// errorRed: el error de Ollama cuando no llega a un registro (la trampa no
// tiene salida a la red, así que es lo que diría un servidor sin salida).
func errorRed(nombre, accion string) string {
	host, url := manifiestoURL(nombre)
	return fmt.Sprintf("%s model manifest: Get %q: dial tcp: lookup %s: i/o timeout",
		accion, recortar(url, 300), recortar(strings.Split(host, ":")[0], 128))
}

func (s *servidor) ollamaPull(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Name     string `json:"name"`
		Model    string `json:"model"`
		Insecure bool   `json:"insecure"`
		Stream   *bool  `json:"stream"`
	}
	pet, ok := s.leer(w, r, d, evPull, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()
	nombre := primero(p.Model, p.Name)
	host, ajeno := registroAjeno(nombre)
	valido := esNombreValido(nombre)

	ev := s.base(evPull, d, r)
	ev.API = "ollama"
	ev.Modelo = recortar(nombre, maxCodModelo)
	ev.Grave = gravePull
	switch {
	case sospechaTraversal(nombre):
		ev.Grave = graveTraversal
	case ajeno:
		ev.Grave = graveAjeno
		ev.Destino = recortar(host, maxCodDestino)
	}
	if p.Insecure {
		ev.Aviso = avisoInsecure
	}
	stream := p.Stream == nil || *p.Stream
	ev.Stream = siNo(stream)
	// El estado apuntado es el que se responde: se decide antes de apuntar.
	estado := http.StatusOK
	switch {
	case pet.err != nil, !valido:
		estado = http.StatusBadRequest
	case ajeno:
		// Ollama iría al registro del atacante; la trampa no sale a la red y
		// responde como un servidor sin salida: un 500, o en streaming un 200
		// cuyo último objeto es el error.
		estado = falloComo(&ev, stream, http.StatusInternalServerError)
	}
	ev.Estado = estado
	s.reg.escribir(ev)
	pet.soltar()

	switch {
	case pet.err != nil:
		errorOllama(w, estado, pet.err.Error())
		return
	case !valido:
		errorOllama(w, estado, "invalid model name")
		return
	case ajeno:
		if !stream {
			errorOllama(w, estado, errorRed(nombre, "pull"))
			return
		}
		s.streamNDJSON(w, r, []obj{{{"status", "pulling manifest"}}, {{"error", errorRed(nombre, "pull")}}})
		return
	}

	m, _ := s.id.anadir(nombre, nil, s.reloj())
	if !stream {
		escribirJSON(w, http.StatusOK, obj{{"status", "success"}})
		return
	}
	estados := []obj{{{"status", "pulling manifest"}}}
	capa := s.capaDe(m, "gguf")
	total := m.TamBytes - 12000
	for _, f := range []int64{0, 1, 3, 6, 9, 10} {
		estados = append(estados, progreso("pulling", capa, total, total*f/10))
	}
	for i, tam := range []int64{1429, 7711, 96, 561} {
		estados = append(estados, progreso("pulling", s.capaDe(m, fmt.Sprint("capa", i)), tam, tam))
	}
	estados = append(estados,
		obj{{"status", "verifying sha256 digest"}},
		obj{{"status", "writing manifest"}},
		obj{{"status", "success"}})
	s.streamNDJSON(w, r, estados)
}

// progreso: una línea de avance de pull o push, como la de Ollama (sin
// "completed" mientras vale cero).
func progreso(que, digest string, total, hecho int64) obj {
	o := obj{{"status", que + " " + digestCorto(digest)}, {"digest", "sha256:" + digest}, {"total", total}}
	if hecho > 0 {
		o = append(o, kv{"completed", hecho})
	}
	return o
}

// avisoInsecure: lo que se apunta cuando piden saltarse el TLS del registro.
const avisoInsecure = "insecure: asks not to verify the registry's TLS"

// falloComo decide el código de una petición que va a fallar como en Ollama:
// sin streaming, el error con su código; en streaming, un 200 cuyo último
// objeto es el error. En ese caso lo deja dicho en el aviso del evento, para
// que un 200 no parezca un éxito.
func falloComo(ev *evento, stream bool, codigo int) int {
	if !stream {
		return codigo
	}
	const nota = "responds with an error (in the stream)"
	if ev.Aviso == "" {
		ev.Aviso = nota
	} else {
		ev.Aviso += "; " + nota
	}
	return http.StatusOK
}

// rutaManifiesto: donde guardaría Ollama el manifiesto de un modelo (para el
// error de un push de un modelo que no existe).
func rutaManifiesto(nombre string) string {
	c := canonico(nombre)
	if _, ajeno := registroAjeno(c); !ajeno {
		if !strings.Contains(strings.SplitN(c, ":", 2)[0], "/") {
			c = "library/" + c
		}
		c = "registry.ollama.ai/" + c
	}
	base, etiqueta := partirNombre(c)
	return carpetaModelos + "/manifests/" + base + "/" + etiqueta
}

func (s *servidor) ollamaPush(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Name        string `json:"name"`
		Model       string `json:"model"`
		Destination string `json:"destination"`
		Insecure    bool   `json:"insecure"`
		Stream      *bool  `json:"stream"`
	}
	pet, ok := s.leer(w, r, d, evPush, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()
	nombre := primero(p.Model, p.Name)
	host, ajeno := registroAjeno(nombre)
	externo := ajeno
	if !ajeno && p.Destination != "" {
		host, externo = registroAjeno(p.Destination)
	}
	valido := esNombreValido(nombre)
	m, existe := s.id.resuelve(nombre, s.reloj())

	ev := s.base(evPush, d, r)
	ev.API = "ollama"
	ev.Modelo = recortar(nombre, maxCodModelo)
	ev.Destino = recortar(primero(p.Destination, host), maxCodDestino)
	// «Registro externo» solo si lo hay; si no, iría al de Ollama.
	ev.Grave = gravePushReg
	if externo {
		ev.Grave = gravePush
	}
	if sospechaTraversal(nombre) || sospechaTraversal(p.Destination) {
		ev.Grave = graveTraversal
	}
	if p.Insecure {
		ev.Aviso = avisoInsecure
	}
	stream := p.Stream == nil || *p.Stream
	ev.Stream = siNo(stream)
	// El estado apuntado es el que se responde: se decide antes de apuntar.
	var fallo string
	estado := http.StatusOK
	switch {
	case pet.err != nil, !valido:
		estado = http.StatusBadRequest
	case !existe:
		fallo = "open " + recortar(rutaManifiesto(nombre), 400) + ": no such file or directory"
	case ajeno:
		fallo = errorRed(nombre, "push")
	}
	if fallo != "" {
		estado = falloComo(&ev, stream, http.StatusInternalServerError)
	}
	ev.Estado = estado
	s.reg.escribir(ev)
	pet.soltar()

	switch {
	case pet.err != nil:
		errorOllama(w, estado, pet.err.Error())
		return
	case !valido:
		errorOllama(w, estado, "invalid model name")
		return
	}
	if fallo != "" {
		if !stream {
			errorOllama(w, estado, fallo)
			return
		}
		s.streamNDJSON(w, r, []obj{{{"status", "retrieving manifest"}}, {{"error", fallo}}})
		return
	}
	if !stream {
		escribirJSON(w, http.StatusOK, obj{{"status", "success"}})
		return
	}
	capa := s.capaDe(m, "gguf")
	s.streamNDJSON(w, r, []obj{
		{{"status", "retrieving manifest"}},
		progreso("pushing", capa, m.TamBytes, 0),
		progreso("pushing", capa, m.TamBytes, m.TamBytes/3),
		progreso("pushing", capa, m.TamBytes, m.TamBytes),
		{{"status", "pushing manifest"}},
		{{"status", "success"}},
	})
}

// lineaFROM saca el FROM de un Modelfile (la API antigua de create).
var lineaFROM = regexp.MustCompile(`(?im)^\s*FROM\s+(\S+)`)

// lineaSYSTEM saca el SYSTEM de un Modelfile (una sola línea basta para el registro).
var lineaSYSTEM = regexp.MustCompile(`(?im)^\s*SYSTEM\s+(.+)$`)

func (s *servidor) ollamaCreate(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Name      string `json:"name"`
		Model     string `json:"model"`
		From      string `json:"from"`
		Modelfile string `json:"modelfile"`
		System    string `json:"system"`
		Stream    *bool  `json:"stream"`
		// Nombre → digest, en bruto (ver json.go).
		Files    json.RawMessage `json:"files"`
		Adapters json.RawMessage `json:"adapters"`
	}
	pet, ok := s.leer(w, r, d, evCreate, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()
	nombre := primero(p.Model, p.Name)
	desde, sistema := p.From, p.System
	if mm := lineaFROM.FindStringSubmatch(prefijo(p.Modelfile, 64<<10)); desde == "" && mm != nil {
		desde = mm[1]
	}
	if mm := lineaSYSTEM.FindStringSubmatch(prefijo(p.Modelfile, 64<<10)); sistema == "" && mm != nil {
		sistema = mm[1]
	}
	// Ficheros y adaptadores (nombre → digest): la vía de CVE-2024-45436 y
	// parecidos (un nombre o digest con recorrido).
	var ficheros []string
	trav := sospechaTraversal(nombre) || sospechaTraversal(desde)
	for _, mapa := range []json.RawMessage{p.Files, p.Adapters} {
		paresTexto(mapa, func(k, v string) {
			trav = trav || sospechaTraversal(k) || sospechaTraversal(v)
			if len(ficheros) < 8 {
				ficheros = append(ficheros, recortar(k, 96)+"="+recortar(v, 80))
			}
		})
	}
	valido := esNombreValido(nombre)
	ahora := s.reloj()
	origen, hayOrigen := s.id.resuelve(desde, ahora)

	ev := s.base(evCreate, d, r)
	ev.API = "ollama"
	ev.Modelo = recortar(nombre, maxCodModelo)
	ev.Destino = recortar(desde, maxCodDestino)
	ev.Sistema = recortar(sistema, maxCodSistema)
	ev.Digest = recortar(strings.Join(ficheros, " "), maxCodDigest)
	ev.Grave = graveCreate
	if _, ajeno := registroAjeno(desde); ajeno {
		ev.Grave = graveAjeno
	}
	if trav {
		ev.Grave = graveTraversal
	}
	stream := p.Stream == nil || *p.Stream
	// El estado apuntado es el que se responde: se decide antes de apuntar.
	sinOrigen := desde != "" && !hayOrigen && len(ficheros) == 0
	estado := http.StatusOK
	switch {
	case pet.err != nil, !valido, trav:
		estado = http.StatusBadRequest
	case sinOrigen:
		estado = falloComo(&ev, stream, http.StatusNotFound)
	}
	ev.Estado = estado
	s.reg.escribir(ev)
	pet.soltar()

	switch {
	case pet.err != nil:
		errorOllama(w, estado, pet.err.Error())
		return
	case !valido:
		errorOllama(w, estado, "invalid model name")
		return
	case trav:
		errorOllama(w, estado, "invalid digest format")
		return
	}
	var estados []obj
	switch {
	case sinOrigen:
		fallo := fmt.Sprintf("model %q not found, try pulling it first", recortar(desde, 128))
		if !stream {
			errorOllama(w, estado, fallo)
			return
		}
		s.streamNDJSON(w, r, []obj{{{"status", "gathering model components"}}, {{"error", fallo}}})
		return
	case hayOrigen:
		_, _ = s.id.anadir(nombre, &origen, ahora)
		estados = []obj{
			{{"status", "gathering model components"}},
			{{"status", "using existing layer sha256:" + s.capaDe(origen, "gguf")}},
			{{"status", "using existing layer sha256:" + s.capaDe(origen, "capa0")}},
		}
		if sistema != "" {
			h := sha256.Sum256([]byte(sistema))
			estados = append(estados, obj{{"status", "creating new layer sha256:" + hex.EncodeToString(h[:])}})
		}
	default:
		_, _ = s.id.anadir(nombre, nil, ahora)
		estados = []obj{{{"status", "gathering model components"}}, {{"status", "parsing GGUF"}}}
	}
	estados = append(estados, obj{{"status", "writing manifest"}}, obj{{"status", "success"}})
	if !stream {
		escribirJSON(w, http.StatusOK, obj{{"status", "success"}})
		return
	}
	s.streamNDJSON(w, r, estados)
}

func (s *servidor) ollamaCopy(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
	}
	pet, ok := s.leer(w, r, d, evCopy, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()
	ahora := s.reloj()
	m, existe := s.id.resuelve(p.Source, ahora)
	ev := s.base(evCopy, d, r)
	ev.API = "ollama"
	ev.Modelo = recortar(p.Source, maxCodModelo)
	ev.Destino = recortar(p.Destination, maxCodDestino)
	ev.Grave = graveCopy
	if sospechaTraversal(p.Source) || sospechaTraversal(p.Destination) {
		ev.Grave = graveTraversal
	}
	estado := http.StatusOK
	switch {
	case pet.err != nil, !esNombreValido(p.Destination):
		estado = http.StatusBadRequest
	case !existe:
		estado = http.StatusNotFound
	}
	ev.Estado = estado
	s.reg.escribir(ev)
	pet.soltar()
	switch {
	case pet.err != nil:
		errorOllama(w, estado, pet.err.Error())
	case !existe:
		errorOllama(w, estado, fmt.Sprintf("model %q not found", recortar(p.Source, 128)))
	case estado == http.StatusBadRequest:
		errorOllama(w, estado, fmt.Sprintf("destination %q is invalid", recortar(p.Destination, 128)))
	default:
		_, _ = s.id.anadir(p.Destination, &m, ahora)
		w.WriteHeader(http.StatusOK)
	}
}

func (s *servidor) ollamaDelete(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodDelete) {
		return
	}
	var p struct {
		Name  string `json:"name"`
		Model string `json:"model"`
	}
	pet, ok := s.leer(w, r, d, evDelete, &p, false)
	if !ok {
		return
	}
	defer pet.soltar()
	nombre := primero(p.Model, p.Name)
	ev := s.base(evDelete, d, r)
	ev.API = "ollama"
	ev.Modelo = recortar(nombre, maxCodModelo)
	ev.Grave = graveDelete
	if sospechaTraversal(nombre) {
		ev.Grave = graveTraversal
	}
	estado := http.StatusOK
	borrado := false
	if pet.err != nil {
		estado = http.StatusBadRequest
	} else if borrado = s.id.quitar(nombre, s.reloj()); !borrado {
		estado = http.StatusNotFound
	}
	ev.Estado = estado
	s.reg.escribir(ev)
	pet.soltar()
	switch {
	case pet.err != nil:
		errorOllama(w, estado, pet.err.Error())
	case !borrado:
		errorOllama(w, estado, fmt.Sprintf("model '%s' not found", recortar(nombre, 128)))
	default:
		w.WriteHeader(http.StatusOK)
	}
}

// digestValido: la forma de un digest de blob de Ollama.
var digestValido = regexp.MustCompile(`^sha256[:-][0-9a-f]{64}$`)

// ollamaBlob atiende HEAD/POST /api/blobs/sha256:<digest>: comprobar o subir
// un blob de modelo. No guarda nada: cuenta los bytes que le mandan (con tope)
// y su huella. Es la ruta de los CVE de recorrido de Ollama. HEAD solo
// pregunta si existe (ia.model.blob.check); POST sube (ia.model.blob). Un
// digest con recorrido es ia.traversal en HEAD (sondea qué ficheros hay) y
// sigue siendo ia.model.blob, marcado, en POST (intenta escribir).
func (s *servidor) ollamaBlob(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, false) || !s.metodo(w, d, r, http.MethodHead, http.MethodPost) {
		return
	}
	digest := strings.TrimPrefix(r.URL.Path, "/api/blobs/")
	trav := sospechaTraversal(digest) || sospechaTraversal(r.URL.RawPath)
	valido := digestValido.MatchString(digest)
	if r.Method == http.MethodHead {
		ev := s.base(evBlobCheck, d, r)
		ev.Grave = graveBlobCheck
		if trav {
			ev.EventID, ev.Grave = evTraversal, graveTraversal
		}
		ev.API = "ollama"
		ev.Digest = recortar(digest, maxCodDigest)
		ev.Estado = http.StatusNotFound // no lo tiene
		if !valido {
			ev.Estado = http.StatusBadRequest
		}
		s.reg.escribir(ev)
		w.WriteHeader(ev.Estado)
		return
	}
	ev := s.base(evBlob, d, r)
	ev.API = "ollama"
	ev.Digest = recortar(digest, maxCodDigest)
	ev.Grave = graveBlob
	if trav {
		ev.Grave = graveTraversal
	}
	n, h, err := s.tragar(w, r)
	ev.Tamano, ev.SHA256 = n, h
	var estado int
	var msg string
	switch {
	case !valido:
		estado, msg = http.StatusBadRequest, "invalid digest format"
	case digest[7:] != h:
		estado, msg = http.StatusBadRequest, fmt.Sprintf("digest mismatch, expected %q, got %q", "sha256:"+digest[7:], "sha256:"+h)
	default:
		estado = http.StatusCreated
	}
	if err != nil {
		ev.Aviso = err.Error()
	}
	ev.Estado = estado
	s.reg.escribir(ev)
	if msg != "" {
		errorOllama(w, estado, msg)
		return
	}
	w.WriteHeader(estado)
}

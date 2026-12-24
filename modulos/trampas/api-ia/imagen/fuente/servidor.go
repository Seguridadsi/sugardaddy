// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// servidor: el estado de la trampa.
type servidor struct {
	cfg   conf
	id    *identidad
	reg   *registrador
	conex *contadorConex
	// cuerpos: plazas para leer y decodificar cuerpos a la vez. Cada plaza
	// retiene como mucho unas pocas veces maxCuerpo hasta que el evento queda
	// apuntado: así la memoria tiene techo aunque cientos de conexiones manden
	// a la vez su cuerpo más grande.
	cuerpos  chan struct{}
	muPlazas sync.Mutex
	plazasIP map[string]int // plazas de lectura que retiene cada IP
	// claves: claves ya apuntadas hace poco por IP (cada clave distinta se
	// apunta; la misma repetida en cada petición, una vez por ventana).
	claves  *recientes
	espera  time.Duration // lo que espera un cuerpo a tener plaza (esperaCola)
	plazo   time.Duration // lo que puede tardar en llegar un cuerpo (plazoCuerpo)
	reloj   func() time.Time
	parando atomic.Bool
	// vis: lo que se recuerda de cada IP para el saldo (idea 2) y la
	// primera instalación (idea 5), con tope (visitantes.go).
	vis *visitantes
	// umbral: usos del modelo por IP antes del error de saldo (de la semilla).
	umbral int
	// pausaLLM espera lo que tardaría un upstream de verdad (entre a y b ms);
	// las pruebas la cambian por una que no espera.
	pausaLLM func(r *http.Request, a, b int)
}

func nuevoServidor(cfg conf, semilla string, reg *registrador, arranque time.Time) *servidor {
	return &servidor{
		cfg:      cfg,
		id:       nuevaIdentidad(cfg, semilla, arranque),
		reg:      reg,
		conex:    nuevoContador(cfg.maxConex, cfg.maxConexIP),
		cuerpos:  make(chan struct{}, cfg.maxCuerpos),
		plazasIP: map[string]int{},
		claves:   &recientes{m: map[string]time.Time{}},
		espera:   esperaCola,
		plazo:    plazoCuerpo,
		reloj:    time.Now,
		vis:      &visitantes{m: map[string]*visitante{}},
		umbral:   umbralSaldo(semilla),
		pausaLLM: pausaReal,
	}
}

// rutas monta el enrutador. Lo que no encaje en ninguna ruta conocida cae en
// raiz, que responde como Ollama (el 404 en texto de gin) y registra el
// descubrimiento: así los escaneos de rutas quedan apuntados.
func (s *servidor) rutas() http.Handler {
	mux := http.NewServeMux()

	// API de Ollama.
	mux.HandleFunc("/api/version", s.ollamaVersion)
	mux.HandleFunc("/api/tags", s.ollamaTags)
	mux.HandleFunc("/api/ps", s.ollamaPs)
	mux.HandleFunc("/api/show", s.ollamaShow)
	mux.HandleFunc("/api/generate", s.ollamaGenerate)
	mux.HandleFunc("/api/chat", s.ollamaChat)
	mux.HandleFunc("/api/embeddings", s.ollamaEmbeddings)
	mux.HandleFunc("/api/embed", s.ollamaEmbeddings)
	mux.HandleFunc("/api/pull", s.ollamaPull)
	mux.HandleFunc("/api/push", s.ollamaPush)
	mux.HandleFunc("/api/create", s.ollamaCreate)
	mux.HandleFunc("/api/copy", s.ollamaCopy)
	mux.HandleFunc("/api/delete", s.ollamaDelete)
	mux.HandleFunc("/api/blobs/", s.ollamaBlob)
	// Sin digest: el 404 de gin. Registrada aparte para que el ServeMux no
	// redirija a "/api/blobs/" (una redirección que Ollama no da).
	mux.HandleFunc("/api/blobs", s.raiz)

	// API compatible con OpenAI.
	mux.HandleFunc("/v1/models", s.openaiModels)
	mux.HandleFunc("/v1/models/", s.openaiModelUno)
	mux.HandleFunc("/v1/chat/completions", s.openaiChat)
	mux.HandleFunc("/v1/completions", s.openaiCompletions)
	mux.HandleFunc("/v1/embeddings", s.openaiEmbeddings)

	// API de mensajes compatible con Anthropic (anthropic.go).
	mux.HandleFunc("/v1/messages", s.anthropicMessages)

	// Ajustes de conexión al proveedor de pago, al estilo de Open WebUI
	// (saldo.go): siempre, porque el error de saldo manda ahí.
	mux.HandleFunc("/openai/config", s.openaiConfig)
	mux.HandleFunc("/openai/config/update", s.openaiConfigUpdate)
	mux.HandleFunc("/openai/verify", s.openaiVerify)

	// Primera instalación abierta (alta.go): solo con el parámetro encendido.
	s.montarAlta(mux)

	// Raíz: Ollama responde "Ollama is running".
	mux.HandleFunc("/", s.raiz)
	return s.envoltorio(mux)
}

// --- registro de la petición -------------------------------------------------

// base rellena los campos comunes de un evento desde la petición.
func (s *servidor) base(id string, d *datosConn, r *http.Request) evento {
	return evento{
		EventID:   id,
		Session:   d.session,
		SrcIP:     d.ip,
		SrcPort:   d.puerto,
		Metodo:    recortar(r.Method, maxCodMetodo),
		Ruta:      recortar(r.URL.Path, maxCodRuta),
		Consulta:  recortar(r.URL.RawQuery, maxCodConsulta),
		UserAgent: recortar(r.Header.Get("User-Agent"), maxCodUserAgent),
		Cabeceras: nombresCabeceras(r.Header),
	}
}

// descubre apunta un descubrimiento (alguien mira qué hay) con el código que
// se le va a responder.
func (s *servidor) descubre(d *datosConn, r *http.Request, estado int, modelo string) {
	ev := s.base(evDiscovery, d, r)
	ev.Estado = estado
	ev.Modelo = recortar(modelo, maxCodModelo)
	s.reg.escribir(ev)
}

// --- claves ------------------------------------------------------------------

// clavePresentada saca la credencial que trae la petición, por donde venga.
// Devuelve la clave completa (o usuario/contraseña en Basic), de qué cabecera
// sale y de qué proveedor parece por su forma.
func clavePresentada(r *http.Request) (clave, usuario, cabecera, proveedor string) {
	if a := r.Header.Get("Authorization"); a != "" {
		if v, ok := recortaPrefijo(a, "Bearer "); ok {
			v = strings.TrimSpace(v)
			return recortar(v, maxCodClave), "", "authorization-bearer", proveedorDe(v)
		}
		if v, ok := recortaPrefijo(a, "Basic "); ok {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v)); err == nil {
				u, p, _ := strings.Cut(string(dec), ":")
				return recortar(p, maxCodClave), recortar(u, maxCodUsuario), "authorization-basic", proveedorDe(p)
			}
		}
		return recortar(a, maxCodClave), "", "authorization", proveedorDe(a)
	}
	for _, h := range []string{"X-Api-Key", "Api-Key", "X-Goog-Api-Key"} {
		if v := r.Header.Get(h); v != "" {
			return recortar(v, maxCodClave), "", strings.ToLower(h), proveedorDe(v)
		}
	}
	return "", "", "", ""
}

func recortaPrefijo(s, pre string) (string, bool) {
	if len(s) >= len(pre) && strings.EqualFold(s[:len(pre)], pre) {
		return s[len(pre):], true
	}
	return "", false
}

// proveedorDe adivina de qué servicio es una clave por su forma. Son prefijos
// públicos y conocidos; no valida nada contra nadie.
func proveedorDe(clave string) string {
	c := strings.TrimSpace(clave)
	switch {
	case c == "":
		return ""
	case strings.HasPrefix(c, "sk-ant-"):
		return "anthropic"
	case strings.HasPrefix(c, "sk-or-"):
		return "openrouter"
	case strings.HasPrefix(c, "sk-proj-"), strings.HasPrefix(c, "sk-svcacct-"), strings.HasPrefix(c, "sk-admin-"), strings.HasPrefix(c, "sk-"):
		return "openai"
	case strings.HasPrefix(c, "AIza"):
		return "google"
	case strings.HasPrefix(c, "gsk_"):
		return "groq"
	case strings.HasPrefix(c, "hf_"):
		return "huggingface"
	case strings.HasPrefix(c, "xai-"):
		return "xai"
	case strings.HasPrefix(c, "r8_"):
		return "replicate"
	case strings.HasPrefix(c, "pplx-"):
		return "perplexity"
	case strings.HasPrefix(c, "nvapi-"):
		return "nvidia"
	case strings.HasPrefix(c, "AKIA"), strings.HasPrefix(c, "ASIA"):
		return "aws"
	}
	return "unknown"
}

// auth registra la credencial probada (si la hay) y dice si la petición está
// autorizada y si traía credencial. En modo abierto (sin clave configurada)
// todo está autorizado, pero la clave probada se guarda igual: es lo que se
// vigila. Con clave configurada, solo pasa quien la acierte.
func (s *servidor) auth(d *datosConn, r *http.Request) (proceder, presentada bool) {
	clave, usuario, cabecera, proveedor := clavePresentada(r)
	if clave == "" && usuario == "" {
		return s.cfg.clave == "", false
	}
	configurada := s.cfg.clave != ""
	acierto := configurada &&
		subtle.ConstantTimeCompare([]byte(clave), []byte(s.cfg.clave)) == 1
	proceder = !configurada || acierto

	a := s.base(evAuth, d, r)
	a.Password = clave
	a.Usuario = usuario
	a.Cabecera = cabecera
	a.Proveedor = proveedor
	a.Aceptada = siNo(proceder)
	switch {
	case acierto:
		// ia.auth.ok solo cuando la clave configurada se acierta: alguien la
		// conocía (la ha robado de donde la dejamos) o la ha adivinado.
		a.EventID = evAuthOK
		a.Grave = graveClaveBuena
	case proveedor != "unknown":
		a.Grave = graveRoboClave
	default:
		a.Grave = graveClave
	}
	// La misma clave en cada petición de un mismo cliente no llena el
	// registro: se apunta una vez por IP y ventana; cada clave distinta, sí.
	h := sha256.Sum256([]byte(usuario + "\x00" + clave))
	k := claveIP(d.ip) + "|" + a.EventID + "|" + a.Aceptada + "|" + hex.EncodeToString(h[:12])
	if s.claves.nueva(k, s.reloj()) {
		s.reg.escribir(a)
	}
	return proceder, true
}

// puerta deja pasar la petición si la clave vale (o si la API va abierta). Si
// no, la apunta y responde 401 como el proxy con clave que se finge delante
// del servidor. Devuelve false si cortó la petición.
func (s *servidor) puerta(w http.ResponseWriter, d *datosConn, r *http.Request, estiloOpenAI bool) bool {
	ok, presentada := s.auth(d, r)
	if ok {
		return true
	}
	if !presentada {
		// Sin clave: queda el descubrimiento, con su 401.
		s.descubre(d, r, http.StatusUnauthorized, "")
	}
	if estiloOpenAI {
		escribirJSON(w, http.StatusUnauthorized, obj{{"error", obj{
			{"message", "Incorrect API key provided."},
			{"type", "invalid_request_error"},
			{"param", nil},
			{"code", "invalid_api_key"},
		}}})
	} else {
		escribirJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
	}
	return false
}

// recientes: claves ya apuntadas, con tope de memoria.
type recientes struct {
	mu sync.Mutex
	m  map[string]time.Time
}

const (
	ventanaClave = 10 * time.Minute
	maxRecientes = 4096
)

// nueva dice si k no se ha visto en la ventana, y la apunta.
func (c *recientes) nueva(k string, ahora time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.m[k]; ok && ahora.Sub(t) < ventanaClave {
		return false
	}
	if len(c.m) >= maxRecientes {
		for x, t := range c.m {
			if ahora.Sub(t) >= ventanaClave {
				delete(c.m, x)
			}
		}
		if len(c.m) >= maxRecientes {
			c.m = map[string]time.Time{}
		}
	}
	c.m[k] = ahora
	return true
}

// --- métodos y errores como Ollama -------------------------------------------

// metodo comprueba el método. Ollama (gin, sin HandleMethodNotAllowed)
// responde a un método que no toca igual que a una ruta que no existe: el 404
// en texto. Se apunta como descubrimiento.
func (s *servidor) metodo(w http.ResponseWriter, d *datosConn, r *http.Request, quiere ...string) bool {
	for _, q := range quiere {
		if r.Method == q {
			return true
		}
	}
	s.descubre(d, r, http.StatusNotFound, "")
	noEncontrado(w)
	return false
}

// noEncontrado: el 404 por defecto de gin, el servidor HTTP de Ollama.
func noEncontrado(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "404 page not found")
}

// errorOllama: un error de la API de Ollama ({"error": "..."}).
func errorOllama(w http.ResponseWriter, estado int, msg string) {
	escribirJSON(w, estado, map[string]any{"error": msg})
}

// errorOpenAI: un error de la capa compatible con OpenAI de Ollama.
func errorOpenAI(w http.ResponseWriter, estado int, msg string) {
	tipo := "api_error"
	switch estado {
	case http.StatusBadRequest:
		tipo = "invalid_request_error"
	case http.StatusNotFound:
		tipo = "not_found_error"
	}
	escribirJSON(w, estado, obj{{"error", obj{{"message", msg}, {"type", tipo}, {"param", nil}, {"code", nil}}}})
}

// --- cuerpos -----------------------------------------------------------------

// msgOcupado: lo que responde Ollama cuando su cola está llena.
const msgOcupado = "server busy, please try again.  maximum pending requests exceeded"

// esperaCola: lo que espera una petición a que haya plaza para leer su cuerpo.
const esperaCola = 5 * time.Second

// plazoCuerpo: lo que puede tardar en llegar un cuerpo entero.
const plazoCuerpo = 20 * time.Second

// tomarPlaza reserva una plaza de lectura para la IP k: falla en seguida si la
// IP ya tiene su parte, o tras la espera si no queda ninguna.
func (s *servidor) tomarPlaza(r *http.Request, k string) bool {
	s.muPlazas.Lock()
	if s.plazasIP[k] >= max(1, cap(s.cuerpos)/4) {
		s.muPlazas.Unlock()
		return false
	}
	s.plazasIP[k]++
	s.muPlazas.Unlock()
	t := time.NewTimer(s.espera)
	defer t.Stop()
	select {
	case s.cuerpos <- struct{}{}:
		return true
	case <-r.Context().Done():
	case <-t.C:
	}
	s.devolverIP(k)
	return false
}

func (s *servidor) soltarPlaza(k string) {
	<-s.cuerpos
	s.devolverIP(k)
}

func (s *servidor) devolverIP(k string) {
	s.muPlazas.Lock()
	defer s.muPlazas.Unlock()
	if s.plazasIP[k]--; s.plazasIP[k] <= 0 {
		delete(s.plazasIP, k)
	}
}

var errSinCuerpo = errors.New("missing request body")

// peticion: lo leído de un cuerpo JSON.
type peticion struct {
	bytes    int   // bytes leídos (como mucho maxCuerpo)
	grande   bool  // el cuerpo pasaba de maxCuerpo y no se leyó entero
	err      error // cuerpo vacío o que no es JSON (los tipos raros no cuentan)
	soltarlo func()
}

// soltar devuelve la plaza (se puede llamar varias veces).
func (p peticion) soltar() {
	if p.soltarlo != nil {
		p.soltarlo()
	}
}

// leer toma una plaza, lee el cuerpo con tope de tamaño y de tiempo y lo
// decodifica en v. Una IP no retiene más de una cuarta parte de las plazas (un
// cuerpo que llega gota a gota no ciega la trampa para los demás). Sin plaza,
// responde 503 como Ollama con la cola llena, lo apunta (id: el evento de la
// ruta, con estado 503) y devuelve false. Quien llama suelta la plaza en
// cuanto ha apuntado su evento.
func (s *servidor) leer(w http.ResponseWriter, r *http.Request, d *datosConn, id string, v any, openai bool) (peticion, bool) {
	var p peticion
	k := claveIP(d.ip)
	if !s.tomarPlaza(r, k) {
		if r.Context().Err() == nil {
			ev := s.base(id, d, r)
			ev.Estado = http.StatusServiceUnavailable
			ev.Aviso = "no slot to read the body (queue full)"
			s.reg.escribir(ev)
			if openai {
				errorOpenAI(w, http.StatusServiceUnavailable, msgOcupado)
			} else {
				errorOllama(w, http.StatusServiceUnavailable, msgOcupado)
			}
		}
		return p, false
	}
	var una sync.Once
	p.soltarlo = func() { una.Do(func() { s.soltarPlaza(k) }) }

	// El cuerpo tiene que llegar en un plazo, no gota a gota. Leído entero,
	// se quita el plazo para que no corte una respuesta en streaming. Si no
	// llegó entero, se deja: net/http intenta descartar el resto antes de
	// responder, y sin plazo esperaría al cuerpo gota a gota indefinidamente.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(s.plazo))
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.maxCuerpo)
	// Con Content-Length, el búfer se reserva una vez y a su medida (con
	// tope): io.ReadAll lo iría doblando y dejaría por cada plaza basura de
	// varias veces el cuerpo.
	var buf bytes.Buffer
	if n := r.ContentLength; n > 0 {
		buf.Grow(int(min(n, s.cfg.maxCuerpo)) + bytes.MinRead)
	}
	_, err := buf.ReadFrom(r.Body)
	b := buf.Bytes()
	if err == nil {
		_ = rc.SetReadDeadline(time.Time{})
	}
	p.bytes = len(b)
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		p.grande = true
		p.err = errors.New("http: request body too large")
	case err != nil:
		p.err = io.ErrUnexpectedEOF
	case len(b) == 0:
		p.err = errSinCuerpo
	default:
		var ute *json.UnmarshalTypeError
		// Un campo de tipo raro no invalida el resto (se usa lo que se pueda);
		// un JSON roto, sí, con el mismo mensaje que daría Ollama (que usa la
		// misma biblioteca).
		if e := json.Unmarshal(b, v); e != nil && !errors.As(e, &ute) {
			p.err = e
		}
	}
	return p, true
}

// huellaPrompt: tamaño y sha256 del texto entero (aunque en el registro solo se
// guarde un prefijo), para reconocer prompts repetidos sin guardarlos enteros.
func huellaPrompt(texto string) (int, string) {
	h := sha256.Sum256([]byte(texto))
	return len(texto), hex.EncodeToString(h[:])
}

// --- respuestas --------------------------------------------------------------

// kv y obj: un objeto JSON con sus claves en un orden fijo. Ollama responde
// con structs de Go, cuyo orden de campos se nota en los bytes; un mapa de Go
// saldría en orden alfabético y delataría la trampa a quien compare.
type kv struct {
	k string
	v any
}

type obj []kv

func (o obj) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, p := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(p.k)
		b.Write(k)
		b.WriteByte(':')
		v, err := json.Marshal(p.v)
		if err != nil {
			return nil, err
		}
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// escribirJSON escribe una respuesta JSON compacta, como gin.
func escribirJSON(w http.ResponseWriter, estado int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(estado)
	b, _ := json.Marshal(v)
	_, _ = w.Write(b)
}

// streamNDJSON escribe una secuencia de objetos JSON, uno por línea, con una
// pausa entre cada uno (como un modelo generando en CPU). Para si el cliente
// se va o si la trampa está parando.
func (s *servidor) streamNDJSON(w http.ResponseWriter, r *http.Request, objetos []obj) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	for i, o := range objetos {
		if s.parando.Load() {
			return
		}
		// Cada trozo con su hora, como los va generando el modelo.
		for j := range o {
			if o[j].k == "created_at" {
				o[j].v = s.reloj().UTC().Format(time.RFC3339Nano)
			}
		}
		b, _ := json.Marshal(o)
		if _, err := w.Write(append(b, '\n')); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
		if i < len(objetos)-1 && !s.dormir(r) {
			return
		}
	}
}

// streamSSE escribe eventos "data: {...}" como la API compatible con OpenAI en
// streaming, con la misma pausa y el cierre "data: [DONE]".
func (s *servidor) streamSSE(w http.ResponseWriter, r *http.Request, objetos []obj) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	for _, o := range objetos {
		if s.parando.Load() {
			return
		}
		b, _ := json.Marshal(o)
		if _, err := io.WriteString(w, "data: "+string(b)+"\n\n"); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
		if !s.dormir(r) {
			return
		}
	}
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
	if fl != nil {
		fl.Flush()
	}
}

// dormir espera la pausa del streaming, cortando si el cliente se va. Devuelve
// false si hay que dejar de escribir.
func (s *servidor) dormir(r *http.Request) bool {
	if s.cfg.pausa <= 0 {
		return true
	}
	t := time.NewTimer(s.cfg.pausa)
	defer t.Stop()
	select {
	case <-r.Context().Done():
		return false
	case <-t.C:
		return true
	}
}

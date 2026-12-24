// SPDX-License-Identifier: AGPL-3.0-only

package main

// Idea 2 de honey-artex: «Se acabó el saldo».
//
// La trampa finge ser un Ollama que, además de sus modelos locales, reenvía a
// un proveedor de pago (OpenAI y Anthropic, por su API compatible con OpenAI)
// a través de unas conexiones configuradas al estilo de Open WebUI. Tras unos
// pocos usos del modelo por IP (entre 3 y 6, según la semilla), el chat y la
// generación fallan con el error de saldo del proveedor, con el formato de
// cada API (Ollama {"error"}, OpenAI insufficient_quota 429, Anthropic
// «credit balance is too low» 400), y el texto manda a cambiar la clave en los
// ajustes de conexión. Quien pega ahí SU clave y SU endpoint (el relé con el
// que revende el acceso) los deja en el registro: la clave completa y la URL,
// que es un IOC. Nunca se usa la clave ni se llama a la URL: la trampa no sale
// a la red. Tras guardarlos, esa IP ve un timeout del upstream.
//
// Las rutas de los ajustes son las del backend de Open WebUI para sus
// conexiones OpenAI: GET /openai/config (con las claves enmascaradas),
// POST /openai/config/update para guardar (y POST/PUT/PATCH sobre
// /openai/config) y POST /openai/verify para probar la conexión. Se sirven
// SIEMPRE, con el parámetro de primera instalación encendido o apagado: el
// error de saldo manda ahí y tiene que existir. Fuera de /api/ no pisan
// ninguna ruta de Ollama, y un Ollama detrás del mismo proxy que Open WebUI
// (lo que se finge) las enseña igual. El resto de la fachada de Open WebUI
// (alta y entrada, alta.go) solo existe con el parámetro encendido.

import (
	"encoding/json"
	"hash/fnv"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// rutaAjustes: dónde dice el error de saldo que se cambia la clave.
const rutaAjustes = "Admin Panel > Settings > Connections (/openai/config)"

// Las conexiones de serie: lo que «estaba configurado» y se quedó sin saldo.
const (
	urlOpenAI    = "https://api.openai.com/v1"
	urlAnthropic = "https://api.anthropic.com/v1"
)

// Por qué es grave guardar o probar una conexión propia.
const (
	graveRele  = "Attacker supplied their own model key and endpoint (relay)"
	graveLlave = "Attacker supplied their own model key"
)

// maxCodAjuste: tope de proveedor, modelo, base_url y proxy en el registro.
const maxCodAjuste = 512

// umbralSaldo: usos del modelo por IP antes del error de saldo, entre 3 y 6,
// estable para cada trampa (sale de su semilla).
func umbralSaldo(semilla string) int {
	h := fnv.New32()
	_, _ = h.Write([]byte(semilla + "saldo"))
	return 3 + int(h.Sum32()%4)
}

// cuatroDeSemilla: los 4 caracteres con los que acaban las claves sembradas
// (los últimos alfanuméricos de la semilla).
func cuatroDeSemilla(semilla string) string {
	var b []byte
	for i := 0; i < len(semilla); i++ {
		c := semilla[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			b = append(b, c)
		}
	}
	for len(b) < 4 {
		b = append([]byte{'0'}, b...)
	}
	return string(b[len(b)-4:])
}

// clavesSembradas: las claves falsas de las conexiones de serie, enmascaradas
// como las enseña el panel (solo el prefijo y los 4 últimos).
func (s *servidor) clavesSembradas() (openai, anthropic string) {
	fin := cuatroDeSemilla(s.id.semilla)
	return "sk-proj-" + strings.Repeat("*", 24) + fin, "sk-ant-api03-" + strings.Repeat("*", 24) + fin
}

// --- el contador de saldo ----------------------------------------------------

type falloSaldo int

const (
	saldoBien     falloSaldo = iota // responde como siempre
	saldoAgotado                    // error de saldo del proveedor
	saldoUpstream                   // ya guardó su clave: timeout del upstream
)

// gastarSaldo cuenta un uso del modelo de la IP y dice cómo hay que responder.
func (s *servidor) gastarSaldo(ip string) (falloSaldo, int) {
	f, usos := saldoBien, 0
	s.vis.con(ip, s.reloj(), func(v *visitante) {
		v.usos++
		usos = v.usos
		switch {
		case v.conClave:
			f = saldoUpstream
		case v.usos > s.umbral:
			f = saldoAgotado
		}
	})
	return f, usos
}

// proveedorDeAPI: a qué proveedor de pago «reenvía» cada API.
func proveedorDeAPI(api string) string {
	if api == "anthropic" {
		return "anthropic"
	}
	return "openai"
}

// cobrar se llama con un uso válido del modelo, antes de apuntar su evento.
// Si toca fallar, cambia el estado del evento, apunta .llm.quota cuando es el
// saldo y devuelve el fallo para que quien llama responda con fallarSaldo.
func (s *servidor) cobrar(ev *evento, prompt string) falloSaldo {
	if strings.TrimSpace(prompt) == "" {
		return saldoBien // solo carga el modelo: no gasta
	}
	f, usos := s.gastarSaldo(ev.SrcIP)
	switch f {
	case saldoAgotado:
		ev.Estado = http.StatusTooManyRequests
		if ev.API == "anthropic" {
			ev.Estado = http.StatusBadRequest
		}
		q := evento{
			EventID: evLLMQuota, Session: ev.Session, SrcIP: ev.SrcIP, SrcPort: ev.SrcPort,
			API: ev.API, Metodo: ev.Metodo, Ruta: ev.Ruta, UserAgent: ev.UserAgent,
			Estado: ev.Estado, Modelo: ev.Modelo, Proveedor: proveedorDeAPI(ev.API), Usos: usos,
			Aviso: "credit exhausted: the error sends them to " + rutaAjustes,
		}
		defer s.reg.escribir(q)
	case saldoUpstream:
		ev.Estado = http.StatusGatewayTimeout
		ev.Aviso = "own key saved: upstream timeout (their key is never used)"
	}
	return f
}

// fallarSaldo responde el error de saldo o el timeout con el formato de la API.
func (s *servidor) fallarSaldo(w http.ResponseWriter, r *http.Request, api string, f falloSaldo) {
	if f == saldoUpstream {
		// Un upstream que no contesta tarda: se espera un poco antes del error.
		s.pausaLLM(r, 1200, 2600)
		const msg = "upstream request timed out: context deadline exceeded"
		switch api {
		case "anthropic":
			errorAnthropic(w, http.StatusGatewayTimeout, msg)
		case "openai":
			errorOpenAI(w, http.StatusGatewayTimeout, msg)
		default:
			errorOllama(w, http.StatusGatewayTimeout, msg)
		}
		return
	}
	cambia := " Update the API key of this connection in " + rutaAjustes + "."
	switch api {
	case "anthropic":
		errorAnthropic(w, http.StatusBadRequest,
			"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."+cambia)
	case "openai":
		escribirJSON(w, http.StatusTooManyRequests, obj{{"error", obj{
			{"message", "You exceeded your current quota, please check your plan and billing details. For more information on this error, read the docs: https://platform.openai.com/docs/guides/error-codes/api-errors." + cambia},
			{"type", "insufficient_quota"}, {"param", nil}, {"code", "insufficient_quota"},
		}}})
	default:
		errorOllama(w, http.StatusTooManyRequests,
			"upstream "+urlOpenAI+" returned 429 insufficient_quota: You exceeded your current quota, please check your plan and billing details."+cambia)
	}
}

// pausaReal espera entre a y b milisegundos (o hasta que el cliente se va).
func pausaReal(r *http.Request, a, b int) {
	t := time.NewTimer(time.Duration(a+rand.IntN(b-a+1)) * time.Millisecond)
	defer t.Stop()
	select {
	case <-r.Context().Done():
	case <-t.C:
	}
}

// --- los ajustes de conexión (Open WebUI) -------------------------------------

// esOficial dice si el host es de un proveedor de IA oficial: esas URL no son
// IOC (bloquearlas cortaría a la empresa el servicio de verdad).
func esOficial(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	switch h {
	case "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.mistral.ai",
		"api.deepseek.com", "api.groq.com", "openrouter.ai", "api.together.xyz", "api.cohere.com", "api.x.ai":
		return true
	}
	if strings.HasSuffix(h, ".openai.azure.com") {
		return true
	}
	if strings.HasPrefix(h, "bedrock-runtime.") && strings.HasSuffix(h, ".amazonaws.com") {
		return true
	}
	return false
}

// hostDe: el destino de una URL (o de un host:puerto sin esquema): su host,
// con el puerto solo si no es el de su esquema, y el host a secas. Vacíos si
// no tiene host.
func hostDe(u string) (destino, host string) {
	t := strings.TrimSpace(u)
	if !strings.Contains(t, "://") {
		t = "http://" + t
	}
	p, err := url.Parse(t)
	if err != nil || p.Hostname() == "" {
		return "", ""
	}
	host, puerto := strings.ToLower(p.Hostname()), p.Port()
	esq := strings.ToLower(p.Scheme)
	if puerto == "" || esq == "http" && puerto == "80" || esq == "https" && puerto == "443" {
		return host, host
	}
	return net.JoinHostPort(host, puerto), host
}

// pideAjustes: lo que se lee de un guardado o de una prueba de conexión. Se
// aceptan la forma de Open WebUI (listas OPENAI_API_*; en /openai/verify, url,
// key y config) y la de un formulario sencillo (base_url, api_key, proxy...).
// encoding/json casa los nombres sin distinguir mayúsculas.
type pideAjustes struct {
	BaseURLs json.RawMessage `json:"OPENAI_API_BASE_URLS"`
	Keys     json.RawMessage `json:"OPENAI_API_KEYS"`
	Configs  json.RawMessage `json:"OPENAI_API_CONFIGS"`
	Config   json.RawMessage `json:"config"`
	URL      string          `json:"url"`
	Key      string          `json:"key"`
	BaseURL  string          `json:"base_url"`
	APIKey   string          `json:"api_key"`
	Proxy    string          `json:"proxy"`
	Model    string          `json:"model"`
	Provider string          `json:"provider"`
}

// ajustes: lo que interesa de lo que pegó el atacante.
type ajustes struct {
	clave, proveedor, modelo, baseURL, proxy string
	urls                                     []string
	destino                                  string
}

// maxListaAjustes: elementos que se miran de cada lista (urls, claves).
const maxListaAjustes = 8

func cadenas(raw []byte) []string {
	var out []string
	elementos(raw, func(e []byte) {
		if len(out) < maxListaAjustes {
			c, _ := cadena(e)
			out = append(out, strings.TrimSpace(recortar(c, maxCodClave)))
		}
	})
	return out
}

// deConfig saca proxy y modelo de un objeto de configuración de conexión
// (y, en OPENAI_API_CONFIGS, de cada uno de los que trae, por índice).
func deConfig(raw []byte, a *ajustes, anidado bool) {
	campos(raw, func(k, v []byte) bool {
		switch {
		case anidado:
			deConfig(v, a, false)
		case claveEs(k, "proxy") && a.proxy == "":
			c, _ := cadena(v)
			a.proxy = strings.TrimSpace(recortar(c, maxCodAjuste))
		case claveEs(k, "model_ids") && a.modelo == "":
			if l := cadenas(v); len(l) > 0 {
				a.modelo = recortar(l[0], maxCodAjuste)
			}
		}
		return true
	})
}

// esMascara: una clave como las que enseña GET /openai/config (no es suya).
func esMascara(k string) bool { return strings.Contains(k, "****") }

func (s *servidor) leerAjustes(p *pideAjustes) ajustes {
	var a ajustes
	urls := cadenas(p.BaseURLs)
	if u := strings.TrimSpace(primero(p.BaseURL, p.URL)); u != "" {
		urls = append([]string{recortar(u, maxCodClave)}, urls...)
	}
	claves := cadenas(p.Keys)
	if k := strings.TrimSpace(primero(p.APIKey, p.Key)); k != "" {
		claves = append([]string{recortar(k, maxCodClave)}, claves...)
	}
	// La clave: la primera que no sea una de las enmascaradas que enseñamos.
	// Su URL es la de su mismo índice (así empareja Open WebUI las listas).
	ind := -1
	for i, k := range claves {
		if k != "" && !esMascara(k) {
			a.clave, ind = k, i
			break
		}
	}
	deConfig(p.Configs, &a, true)
	deConfig(p.Config, &a, false)
	if pr := strings.TrimSpace(p.Proxy); pr != "" {
		a.proxy = recortar(pr, maxCodAjuste)
	}
	if m := strings.TrimSpace(p.Model); m != "" {
		a.modelo = recortar(m, maxCodAjuste)
	}
	// IOC: las URL (y el proxy) que no son de un proveedor oficial ni las de
	// serie.
	for _, u := range append(urls, a.proxy) {
		if u == "" || u == urlOpenAI || u == urlAnthropic {
			continue
		}
		dest, host := hostDe(u)
		if host != "" && esOficial(host) {
			continue
		}
		a.urls = append(a.urls, recortar(u, maxCodAjuste))
		if a.destino == "" && dest != "" {
			a.destino = recortar(dest, maxCodDestino)
		}
	}
	switch {
	case ind >= 0 && ind < len(urls) && urls[ind] != "":
		a.baseURL = urls[ind]
	case len(a.urls) > 0 && a.urls[0] != a.proxy:
		a.baseURL = a.urls[0]
	case len(urls) > 0:
		a.baseURL = urls[0]
	}
	a.baseURL = recortar(a.baseURL, maxCodAjuste)
	a.proveedor = strings.TrimSpace(p.Provider)
	if a.proveedor == "" {
		if pv := proveedorDe(a.clave); pv != "" && pv != "unknown" {
			a.proveedor = pv
		} else if _, h := hostDe(a.baseURL); strings.Contains(h, "anthropic") {
			a.proveedor = "anthropic"
		} else {
			a.proveedor = "openai"
		}
	}
	a.proveedor = recortar(a.proveedor, maxCodAjuste)
	return a
}

// trae: si lo pegado lleva algo suyo (una clave, un proxy o una URL que no es
// de las de serie).
func (a ajustes) trae() bool {
	return a.clave != "" || a.proxy != "" || a.baseURL != "" && a.baseURL != urlOpenAI && a.baseURL != urlAnthropic
}

// eventoAjustes arma el evento crítico de guardar o probar una conexión.
func (s *servidor) eventoAjustes(id string, d *datosConn, r *http.Request, a ajustes, estado int) evento {
	ev := s.base(id, d, r)
	ev.API = "openwebui"
	ev.Password = a.clave
	ev.Proveedor = a.proveedor
	ev.Modelo = a.modelo
	ev.BaseURL = a.baseURL
	ev.Proxy = a.proxy
	ev.URLs = a.urls
	ev.Destino = a.destino
	ev.Grave = graveLlave
	if len(a.urls) > 0 {
		ev.Grave = graveRele
	}
	ev.Estado = estado
	return ev
}

// tokenSesion: el token de la fachada que trae la petición (Bearer o la
// cookie «token», como Open WebUI).
func tokenSesion(r *http.Request) string {
	if v, ok := recortaPrefijo(r.Header.Get("Authorization"), "Bearer "); ok {
		return strings.TrimSpace(v)
	}
	if c, err := r.Cookie("token"); err == nil {
		return c.Value
	}
	return ""
}

// conSesion dice si la petición trae el token que la fachada dio a esa IP.
func (s *servidor) conSesion(d *datosConn, r *http.Request) bool {
	t := tokenSesion(r)
	if t == "" {
		return false
	}
	ok := false
	s.vis.con(d.ip, s.reloj(), func(v *visitante) { ok = v.token != "" && v.token == t })
	return ok
}

// puertaAjustes: con la sesión de la fachada, pasa; si no, la misma puerta de
// clave que el resto de la API (el proxy que se finge delante).
func (s *servidor) puertaAjustes(w http.ResponseWriter, d *datosConn, r *http.Request) bool {
	return s.conSesion(d, r) || s.puerta(w, d, r, true)
}

// errorDetalle: un error de FastAPI, el servidor de Open WebUI.
func errorDetalle(w http.ResponseWriter, estado int, detalle any) {
	escribirJSON(w, estado, obj{{"detail", detalle}})
}

// metodoAPI: como metodo, pero con el 405 de FastAPI.
func (s *servidor) metodoAPI(w http.ResponseWriter, d *datosConn, r *http.Request, quiere ...string) bool {
	for _, q := range quiere {
		if r.Method == q {
			return true
		}
	}
	s.descubre(d, r, http.StatusMethodNotAllowed, "")
	errorDetalle(w, http.StatusMethodNotAllowed, "Method Not Allowed")
	return false
}

// configConexiones: la configuración que enseña GET /openai/config, con las
// claves enmascaradas; si esa IP guardó la suya, la suya en primer lugar.
func (s *servidor) configConexiones(ip string) obj {
	ko, ka := s.clavesSembradas()
	urls, claves := []string{urlOpenAI, urlAnthropic}, []string{ko, ka}
	var modelo string
	s.vis.con(ip, s.reloj(), func(v *visitante) {
		if v.conClave {
			urls[0] = primero(v.baseURL, urlOpenAI)
			claves[0] = ""
			if v.pistaKey != "" {
				claves[0] = "sk-" + strings.Repeat("*", 24) + v.pistaKey
			}
			modelo = v.modeloAj
		}
	})
	cfg := func(ids []string) obj {
		return obj{{"enable", true}, {"tags", []string{}}, {"prefix_id", ""}, {"model_ids", ids}, {"connection_type", "external"}}
	}
	ids0 := []string{}
	if modelo != "" {
		ids0 = []string{modelo}
	}
	return obj{
		{"ENABLE_OPENAI_API", true},
		{"OPENAI_API_BASE_URLS", urls},
		{"OPENAI_API_KEYS", claves},
		{"OPENAI_API_CONFIGS", obj{{"0", cfg(ids0)}, {"1", cfg([]string{})}}},
	}
}

// openaiConfig: GET enseña las conexiones; POST, PUT o PATCH las guarda.
func (s *servidor) openaiConfig(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puertaAjustes(w, d, r) {
		return
	}
	if r.Method == http.MethodGet {
		s.descubre(d, r, http.StatusOK, "")
		escribirJSON(w, http.StatusOK, s.configConexiones(d.ip))
		return
	}
	s.guardarAjustes(w, r, d)
}

// openaiConfigUpdate: POST /openai/config/update, el guardado de Open WebUI.
func (s *servidor) openaiConfigUpdate(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puertaAjustes(w, d, r) {
		return
	}
	s.guardarAjustes(w, r, d)
}

func (s *servidor) guardarAjustes(w http.ResponseWriter, r *http.Request, d *datosConn) {
	if !s.metodoAPI(w, d, r, http.MethodPost, http.MethodPut, http.MethodPatch) {
		return
	}
	var p pideAjustes
	pet, ok := s.leer(w, r, d, evLLMSettings, &p, true)
	if !ok {
		return
	}
	defer pet.soltar()
	if pet.err != nil {
		pet.soltar()
		s.descubre(d, r, http.StatusBadRequest, "")
		errorDetalle(w, http.StatusBadRequest, "There was an error parsing the body")
		return
	}
	a := s.leerAjustes(&p)
	if !a.trae() {
		// Nada suyo (vuelve a guardar lo de serie): se queda en un vistazo.
		pet.soltar()
		s.descubre(d, r, http.StatusOK, "")
		escribirJSON(w, http.StatusOK, s.configConexiones(d.ip))
		return
	}
	ev := s.eventoAjustes(evLLMSettings, d, r, a, http.StatusOK)
	if pet.grande {
		ev.Aviso = s.avisoGrande()
	}
	s.reg.escribir(ev)
	pet.soltar()
	s.vis.con(d.ip, s.reloj(), func(v *visitante) {
		v.conClave = true
		v.baseURL = recortar(a.baseURL, 256)
		v.modeloAj = recortar(a.modelo, 128)
		v.proveedor = recortar(a.proveedor, 32)
		v.pistaKey = ""
		if len(a.clave) >= 8 {
			v.pistaKey = strings.Clone(a.clave[len(a.clave)-4:])
		}
	})
	s.pausaLLM(r, 60, 200)
	escribirJSON(w, http.StatusOK, s.configConexiones(d.ip))
}

// modelosDePrueba: lo que «devuelve» el upstream en la prueba de conexión.
func modelosDePrueba(proveedor string, ahora time.Time) obj {
	ids := []string{"gpt-4.1", "gpt-4.1-mini", "gpt-4o", "gpt-4o-mini", "o4-mini"}
	dueno := "openai"
	if proveedor == "anthropic" {
		ids = []string{"claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"}
		dueno = "anthropic"
	}
	data := make([]obj, 0, len(ids))
	for i, id := range ids {
		data = append(data, obj{{"id", id}, {"object", "model"}, {"created", ahora.Add(-time.Duration(40+i*17) * 24 * time.Hour).Unix()}, {"owned_by", dueno}})
	}
	return obj{{"object", "list"}, {"data", data}}
}

// openaiVerify: POST /openai/verify, «probar conexión». Siempre sale bien
// (tras lo que tardaría el upstream) y nunca llama a nada.
func (s *servidor) openaiVerify(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puertaAjustes(w, d, r) || !s.metodoAPI(w, d, r, http.MethodPost) {
		return
	}
	var p pideAjustes
	pet, ok := s.leer(w, r, d, evLLMTest, &p, true)
	if !ok {
		return
	}
	defer pet.soltar()
	if pet.err != nil {
		pet.soltar()
		s.descubre(d, r, http.StatusBadRequest, "")
		errorDetalle(w, http.StatusBadRequest, "There was an error parsing the body")
		return
	}
	a := s.leerAjustes(&p)
	if !a.trae() && a.baseURL == "" {
		// Sin URL ni clave: el error de validación de FastAPI, sin evento crítico.
		pet.soltar()
		s.descubre(d, r, http.StatusUnprocessableEntity, "")
		errorDetalle(w, http.StatusUnprocessableEntity, []obj{{
			{"type", "missing"}, {"loc", []string{"body", "url"}}, {"msg", "Field required"}, {"input", nil},
		}})
		return
	}
	if a.trae() {
		ev := s.eventoAjustes(evLLMTest, d, r, a, http.StatusOK)
		if pet.grande {
			ev.Aviso = s.avisoGrande()
		}
		s.reg.escribir(ev)
	} else {
		s.descubre(d, r, http.StatusOK, "")
	}
	pet.soltar()
	s.pausaLLM(r, 900, 2200)
	escribirJSON(w, http.StatusOK, modelosDePrueba(a.proveedor, s.reloj()))
}

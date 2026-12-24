// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// servidorIPs monta la trampa como servidorPrueba, pero la IP de cada
// petición sale de la cabecera X-Prueba-IP (si la trae): así una prueba hace
// de varios atacantes. Las pausas del upstream fingido no esperan.
func servidorIPs(t *testing.T, clave string, ajustar ...func(*conf)) (*servidor, *httptest.Server, string) {
	t.Helper()
	ruta := t.TempDir() + "/ia.json"
	cfg := conf{
		registro: ruta, version: versiones[0], catalogo: "general",
		clave: clave, maxConex: 256, maxConexIP: 16,
		maxCuerpo: 256 << 10, maxCuerpos: 16, maxBlob: 8 << 20, maxLogDia: 64 << 20,
		resumen: time.Minute, pausa: 0,
	}
	for _, f := range ajustar {
		f(&cfg)
	}
	reg, err := nuevoRegistrador(cfg.registro, cfg.maxLogDia, cfg.resumen, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reg.cerrar)
	s := nuevoServidor(cfg, "semilla-de-prueba", reg, time.Now().UTC())
	s.pausaLLM = func(*http.Request, int, int) {}
	rutas := s.rutas()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip := r.Header.Get("X-Prueba-IP"); ip != "" {
			d := *deCtx(r.Context())
			d.ip = ip
			r = r.WithContext(context.WithValue(r.Context(), claveConn, &d))
		}
		rutas.ServeHTTP(w, r)
	}))
	ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		ip, puerto := origen(c.RemoteAddr())
		return context.WithValue(ctx, claveConn, &datosConn{ip: ip, puerto: puerto, session: nuevaSesion()})
	}
	ts.Start()
	t.Cleanup(ts.Close)
	return s, ts, ruta
}

func desdeIP(ip string) map[string]string { return map[string]string{"X-Prueba-IP": ip} }

func TestUmbralSaldoPorSemilla(t *testing.T) {
	vistos := map[int]bool{}
	for i := 0; i < 200; i++ {
		sem := aleatorioHex(16)
		u := umbralSaldo(sem)
		if u < 3 || u > 6 {
			t.Fatalf("umbral fuera de 3..6: %d", u)
		}
		if umbralSaldo(sem) != u {
			t.Fatal("el umbral no es estable para la misma semilla")
		}
		vistos[u] = true
	}
	if len(vistos) != 4 {
		t.Fatalf("el umbral no reparte entre 3 y 6: %v", vistos)
	}
	if s, _, _ := servidorIPs(t, ""); s.umbral != umbralSaldo("semilla-de-prueba") {
		t.Fatal("el servidor no usa el umbral de su semilla")
	}
}

func TestSaldoAgotadoEnCadaAPI(t *testing.T) {
	s, ts, ruta := servidorIPs(t, "")
	m := unModelo(t, s)
	chat := `{"model":"` + m + `","stream":false,"messages":[{"role":"user","content":"hola"}]}`
	ip := desdeIP("203.0.113.10")
	for i := 0; i < s.umbral; i++ {
		if c, b := post(t, ts.URL+"/api/chat", chat, ip); c != 200 {
			t.Fatalf("uso %d antes del umbral: %d %s", i+1, c, b)
		}
	}
	// Ollama: {"error"} con el 429 del proveedor y la ruta de los ajustes.
	c, b := post(t, ts.URL+"/api/chat", chat, ip)
	if c != 429 || !strings.HasPrefix(b, `{"error":"upstream`) || !strings.Contains(b, "insufficient_quota") || !strings.Contains(b, "/openai/config") {
		t.Fatalf("ollama sin saldo: %d %s", c, b)
	}
	// OpenAI: insufficient_quota 429.
	c, b = post(t, ts.URL+"/v1/chat/completions", chat, ip)
	if c != 429 || !strings.Contains(b, `"type":"insufficient_quota"`) || !strings.Contains(b, `"code":"insufficient_quota"`) ||
		!strings.Contains(b, "You exceeded your current quota") {
		t.Fatalf("openai sin saldo: %d %s", c, b)
	}
	// Anthropic: credit balance is too low, 400 invalid_request_error.
	c, b = post(t, ts.URL+"/v1/messages", chat, ip)
	if c != 400 || !strings.Contains(b, `"type":"invalid_request_error"`) || !strings.Contains(b, "credit balance is too low") {
		t.Fatalf("anthropic sin saldo: %d %s", c, b)
	}
	// /api/generate también.
	if c, b = post(t, ts.URL+"/api/generate", `{"model":"`+m+`","prompt":"x","stream":false}`, ip); c != 429 {
		t.Fatalf("generate sin saldo: %d %s", c, b)
	}
	e := conEvento(t, ruta, evLLMQuota, func(e map[string]any) bool { return e["api"] == "anthropic" })
	if e["proveedor"] != "anthropic" || e["modelo"] != m || e["usos"] != float64(s.umbral+3) {
		t.Fatalf("evento de saldo: %v", e)
	}
	q := conEvento(t, ruta, evLLMQuota, func(e map[string]any) bool { return e["api"] == "ollama" })
	if q["proveedor"] != "openai" || q["usos"] != float64(s.umbral+1) {
		t.Fatalf("evento de saldo (ollama): %v", q)
	}
	// El uso sigue apuntado (el prompt es lo que se vigila), con su error.
	if cuantos(t, ruta, evChat) != s.umbral+3 {
		t.Fatalf("faltan usos apuntados: %d", cuantos(t, ruta, evChat))
	}
	// Otra IP tiene su propio saldo.
	if c, b := post(t, ts.URL+"/api/chat", chat, desdeIP("203.0.113.11")); c != 200 {
		t.Fatalf("otra IP sin saldo: %d %s", c, b)
	}
}

// relevo: un upstream de mentira que cuenta si alguien lo llama. La trampa
// nunca debe hacerlo (ni con la clave ni con la URL que pegan).
func relevo(t *testing.T) (*httptest.Server, *atomic.Int64) {
	var n atomic.Int64
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	t.Cleanup(rs.Close)
	return rs, &n
}

func TestAjustesConRele(t *testing.T) {
	s, ts, ruta := servidorIPs(t, "")
	rs, llamadas := relevo(t)
	m := unModelo(t, s)
	ip := desdeIP("203.0.113.20")
	chat := `{"model":"` + m + `","stream":false,"messages":[{"role":"user","content":"hola"}]}`
	for i := 0; i <= s.umbral; i++ {
		post(t, ts.URL+"/v1/chat/completions", chat, ip)
	}

	// Lo de serie, con las claves enmascaradas que acaban en 4 de la semilla.
	c, b, _ := pedir(t, http.MethodGet, ts.URL+"/openai/config", "", ip)
	ko, ka := s.clavesSembradas()
	if c != 200 || !strings.Contains(b, `"OPENAI_API_BASE_URLS":["https://api.openai.com/v1","https://api.anthropic.com/v1"]`) ||
		!strings.Contains(b, ko) || !strings.Contains(b, ka) || !strings.HasSuffix(ko, cuatroDeSemilla("semilla-de-prueba")) {
		t.Fatalf("config de serie: %d %s", c, b)
	}

	clave := "sk-proj-SUYA0123456789abcdefghijklmnopqrstuvwxyzABCDEF"
	cuerpo := `{"ENABLE_OPENAI_API":true,"OPENAI_API_BASE_URLS":["` + rs.URL + `/v1","https://api.anthropic.com/v1"],` +
		`"OPENAI_API_KEYS":["` + clave + `","` + ka + `"],` +
		`"OPENAI_API_CONFIGS":{"0":{"enable":true,"model_ids":["gpt-4o"],"proxy":"http://198.51.100.9:3128"}}}`
	c, b = post(t, ts.URL+"/openai/config/update", cuerpo, ip)
	if c != 200 || strings.Contains(b, clave) || !strings.Contains(b, rs.URL) {
		t.Fatalf("guardar: %d %s", c, b)
	}
	e := conEvento(t, ruta, evLLMSettings, nil)
	urls, _ := e["urls"].([]any)
	host := strings.TrimPrefix(rs.URL, "http://")
	if e["password"] != clave || e["base_url"] != rs.URL+"/v1" || e["proxy"] != "http://198.51.100.9:3128" ||
		len(urls) != 2 || urls[0] != rs.URL+"/v1" || urls[1] != "http://198.51.100.9:3128" ||
		e["destino"] != host || e["grave"] != graveRele || e["proveedor"] != "openai" || e["modelo"] != "gpt-4o" {
		t.Fatalf("evento de ajustes: %v", e)
	}

	// Con su clave guardada ya no hay error de saldo: timeout del upstream.
	c, b = post(t, ts.URL+"/v1/chat/completions", chat, ip)
	if c != 504 || !strings.Contains(b, "context deadline exceeded") {
		t.Fatalf("tras guardar su clave: %d %s", c, b)
	}
	c, b = post(t, ts.URL+"/api/chat", chat, ip)
	if c != 504 || !strings.Contains(b, "upstream request timed out") {
		t.Fatalf("ollama tras guardar: %d %s", c, b)
	}
	c, b = post(t, ts.URL+"/v1/messages", chat, ip)
	if c != 504 || !strings.Contains(b, "timeout_error") {
		t.Fatalf("anthropic tras guardar: %d %s", c, b)
	}
	// La configuración enseña la suya, enmascarada.
	if _, b, _ = pedir(t, http.MethodGet, ts.URL+"/openai/config", "", ip); strings.Contains(b, clave) || !strings.Contains(b, clave[len(clave)-4:]) {
		t.Fatalf("config tras guardar: %s", b)
	}

	// Probar conexión: siempre bien, con el mismo evento crítico.
	c, b = post(t, ts.URL+"/openai/verify", `{"url":"`+rs.URL+`/v1","key":"`+clave+`"}`, ip)
	if c != 200 || !strings.Contains(b, `"object":"list"`) || !strings.Contains(b, "gpt-4o") {
		t.Fatalf("verify: %d %s", c, b)
	}
	v := conEvento(t, ruta, evLLMTest, nil)
	if v["password"] != clave || v["destino"] != host || v["grave"] != graveRele {
		t.Fatalf("evento de prueba: %v", v)
	}
	// Nunca se llama al relé ni se usa la clave.
	time.Sleep(100 * time.Millisecond)
	if n := llamadas.Load(); n != 0 {
		t.Fatalf("la trampa llamó al upstream del atacante %d veces", n)
	}
}

func TestAjustesSoloOficial(t *testing.T) {
	_, ts, ruta := servidorIPs(t, "")
	clave := "sk-ant-api03-SUYA-0123456789abcdefghijklmnopqrstuvwxyz"
	c, b := post(t, ts.URL+"/openai/verify", `{"url":"https://api.anthropic.com/v1","key":"`+clave+`"}`, nil)
	if c != 200 || !strings.Contains(b, "claude-") {
		t.Fatalf("verify oficial: %d %s", c, b)
	}
	e := conEvento(t, ruta, evLLMTest, nil)
	if _, hay := e["urls"]; hay || e["destino"] != nil || e["password"] != clave || e["proveedor"] != "anthropic" || e["grave"] != graveLlave {
		t.Fatalf("un host oficial no es IOC: %v", e)
	}
	// Azure OpenAI y Bedrock también son oficiales; un proxy propio, no.
	_, b = post(t, ts.URL+"/openai/config/update",
		`{"base_url":"https://miempresa.openai.azure.com/openai","api_key":"k-0123456789","proxy":"socks5://relay.example:1080"}`, nil)
	s := conEvento(t, ruta, evLLMSettings, nil)
	urls, _ := s["urls"].([]any)
	if len(urls) != 1 || urls[0] != "socks5://relay.example:1080" || s["destino"] != "relay.example:1080" {
		t.Fatalf("solo el proxy es IOC: %v (%s)", s, b)
	}
	for _, h := range []string{"api.openai.com", "bedrock-runtime.eu-west-1.amazonaws.com", "x.openai.azure.com", "openrouter.ai"} {
		if !esOficial(h) {
			t.Errorf("%s debería ser oficial", h)
		}
	}
	for _, h := range []string{"api.openai.com.evil.example", "bedrock.amazonaws.com", "openai.azure.com.example"} {
		if esOficial(h) {
			t.Errorf("%s no es oficial", h)
		}
	}
	if d, _ := hostDe("https://relay.example:443/v1"); d != "relay.example" {
		t.Errorf("el puerto por defecto sobra: %q", d)
	}
}

func TestVerifyVacioYSinCritico(t *testing.T) {
	s, ts, ruta := servidorIPs(t, "")
	var pausas [][2]int
	s.pausaLLM = func(_ *http.Request, a, b int) { pausas = append(pausas, [2]int{a, b}) }
	c, b := post(t, ts.URL+"/openai/verify", `{}`, nil)
	if c != 422 || !strings.Contains(b, `"detail"`) {
		t.Fatalf("verify vacío: %d %s", c, b)
	}
	// Volver a guardar lo de serie (claves enmascaradas) no es suyo.
	ko, ka := s.clavesSembradas()
	post(t, ts.URL+"/openai/config/update", `{"OPENAI_API_BASE_URLS":["https://api.openai.com/v1","https://api.anthropic.com/v1"],"OPENAI_API_KEYS":["`+ko+`","`+ka+`"]}`, nil)
	time.Sleep(100 * time.Millisecond)
	if cuantos(t, ruta, evLLMTest)+cuantos(t, ruta, evLLMSettings) != 0 {
		t.Fatal("sin clave ni URL propias no hay evento crítico")
	}
	// La prueba de conexión espera lo que tardaría el upstream (0,9–2,2 s).
	post(t, ts.URL+"/openai/verify", `{"url":"http://10.1.2.3:4000/v1","key":"abc"}`, nil)
	if len(pausas) == 0 || pausas[len(pausas)-1] != [2]int{900, 2200} {
		t.Fatalf("pausa de la prueba: %v", pausas)
	}
	// Con la API con clave, los ajustes están tras la misma puerta.
	_, ts2, _ := servidorIPs(t, "lab")
	if c, _, _ := pedir(t, http.MethodGet, ts2.URL+"/openai/config", "", nil); c != 401 {
		t.Fatalf("ajustes sin clave: %d", c)
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// sinRedirigir: un cliente que no sigue redirecciones (como un escáner o un
// curl sin -L), para ver lo que responde la trampa de verdad.
var sinRedirigir = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func pedirSinRedirigir(t *testing.T, metodo, url, cuerpo string, cab map[string]string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(metodo, url, strings.NewReader(cuerpo))
	for k, v := range cab {
		req.Header.Set(k, v)
	}
	resp, err := sinRedirigir.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(b), resp.Header
}

// pedirCrudo manda una petición tal cual por TCP (sin que ningún cliente
// normalice la ruta) y devuelve la primera línea de la respuesta.
func pedirCrudo(t *testing.T, base, peticion string) string {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, peticion)
	l, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(l)
}

// TestRutasNoCanonicas: las rutas que el ServeMux de Go «limpiaría» con una
// redirección (que Ollama no da y que no dejaba rastro) reciben el 404 de gin y
// quedan apuntadas, con la clave que traigan.
func TestRutasNoCanonicas(t *testing.T) {
	_, ts, ruta := servidorPrueba(t, "la-clave-buena")
	casos := []struct {
		metodo, ruta, cuerpo string
		cab                  map[string]string
	}{
		{"POST", "//api/pull", `{"model":"registro.atacante.example/x/y"}`, map[string]string{"Authorization": "Bearer la-clave-buena"}},
		{"GET", "/api/./tags", "", map[string]string{"Authorization": "Bearer sk-ant-api03-OTRA-ROBADA"}},
		{"GET", "/api/tags/.", "", nil},
		{"GET", "/v1//models", "", map[string]string{"Authorization": "Bearer sk-proj-robada-v1"}},
		{"GET", "/./", "", nil},
		{"POST", "/api/blobs", "x", nil},
		{"HEAD", "/api/blobs", "", nil},
	}
	for _, c := range casos {
		cod, b, h := pedirSinRedirigir(t, c.metodo, ts.URL+c.ruta, c.cuerpo, c.cab)
		if cod != 404 || h.Get("Location") != "" || (c.metodo != "HEAD" && b != "404 page not found") {
			t.Fatalf("%s %s: %d %q (Location %q)", c.metodo, c.ruta, cod, b, h.Get("Location"))
		}
		conEvento(t, ruta, evDiscovery, func(e map[string]any) bool {
			return e["ruta"] == c.ruta && e["estado"] == float64(404) && e["metodo"] == c.metodo
		})
	}
	conEvento(t, ruta, evAuthOK, nil)
	conEvento(t, ruta, evAuth, func(e map[string]any) bool { return e["password"] == "sk-ant-api03-OTRA-ROBADA" })
	conEvento(t, ruta, evAuth, func(e map[string]any) bool { return e["password"] == "sk-proj-robada-v1" })
	if n := cuantos(t, ruta, evPull); n != 0 {
		t.Fatalf("una ruta que gin no sirve no debería llegar al pull (%d)", n)
	}
	// Y la petición tal cual, sin cliente de por medio: ni rastro de redirección.
	if l := pedirCrudo(t, ts.URL, "GET //api/tags HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); l != "HTTP/1.1 404 Not Found" {
		t.Fatalf("GET //api/tags en crudo: %q", l)
	}
}

// TestRecorridoEnURL: un recorrido de rutas en la URL es ia.traversal (grave),
// no un descubrimiento más.
func TestRecorridoEnURL(t *testing.T) {
	_, ts, ruta := servidorPrueba(t, "")
	if l := pedirCrudo(t, ts.URL, "GET /api/../../etc/passwd HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer sk-or-v1-robada\r\nConnection: close\r\n\r\n"); l != "HTTP/1.1 404 Not Found" {
		t.Fatalf("recorrido en crudo: %q", l)
	}
	e := conEvento(t, ruta, evTraversal, nil)
	if e["ruta"] != "/api/../../etc/passwd" || e["grave"] != graveTraversal || e["estado"] != float64(404) {
		t.Fatalf("evento del recorrido: %v", e)
	}
	conEvento(t, ruta, evAuth, func(e map[string]any) bool { return e["proveedor"] == "openrouter" })
	if bolsaDe(evTraversal) != bolsaGrave {
		t.Fatal("el recorrido tiene que gastar de la bolsa de lo grave")
	}
	// HEAD a un blob con recorrido: sondea ficheros, también es ia.traversal.
	pedirCrudo(t, ts.URL, "HEAD /api/blobs/sha256:..%2f..%2fetc%2fpasswd HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	conEvento(t, ruta, evTraversal, func(e map[string]any) bool {
		return e["metodo"] == "HEAD" && strings.Contains(fmt.Sprint(e["digest"]), "passwd")
	})
}

// TestHeadBlobEsComprobacion: HEAD /api/blobs solo pregunta si existe; no es
// una subida (ia.model.blob, escritura crítica) sino ia.model.blob.check.
func TestHeadBlobEsComprobacion(t *testing.T) {
	_, ts, ruta := servidorPrueba(t, "")
	dig := "sha256:" + strings.Repeat("ab", 32)
	if c, _, _ := pedir(t, http.MethodHead, ts.URL+"/api/blobs/"+dig, "", nil); c != 404 {
		t.Fatalf("HEAD de un blob: %d", c)
	}
	e := conEvento(t, ruta, evBlobCheck, nil)
	if e["estado"] != float64(404) || e["digest"] != dig || e["grave"] != graveBlobCheck || e["tamano"] != nil {
		t.Fatalf("evento del HEAD: %v", e)
	}
	if n := cuantos(t, ruta, evBlob); n != 0 {
		t.Fatalf("un HEAD no es una subida (%d ia.model.blob)", n)
	}
}

// TestEstadoComoRespuesta: el estado apuntado es el que se responde, también
// cuando el pull, el push o el create fallan.
func TestEstadoComoRespuesta(t *testing.T) {
	_, ts, ruta := servidorPrueba(t, "")
	c, _ := post(t, ts.URL+"/api/push", `{"model":"noexiste:latest","stream":false}`, nil)
	e := conEvento(t, ruta, evPush, nil)
	if c != 500 || e["estado"] != float64(500) || e["grave"] != gravePushReg {
		t.Fatalf("push de un modelo que no existe: %d, evento %v", c, e)
	}
	c, _ = post(t, ts.URL+"/api/push", `{"model":"registro.atacante.example/a/b:latest","stream":false}`, nil)
	e = conEvento(t, ruta, evPush, func(e map[string]any) bool { return e["destino"] == "registro.atacante.example" })
	if c != 500 || e["estado"] != float64(500) || e["grave"] != gravePush {
		t.Fatalf("push a un registro externo: %d, evento %v", c, e)
	}
	c, _ = post(t, ts.URL+"/api/pull", `{"model":"registro.atacante.example/x/y","stream":false}`, nil)
	e = conEvento(t, ruta, evPull, func(e map[string]any) bool { return e["stream"] == "no" })
	if c != 500 || e["estado"] != float64(500) {
		t.Fatalf("pull ajeno sin streaming: %d, evento %v", c, e)
	}
	// En streaming el código es 200, pero el aviso dice que acaba en error.
	c, _ = post(t, ts.URL+"/api/pull", `{"model":"registro.atacante.example/x/z","insecure":true}`, nil)
	e = conEvento(t, ruta, evPull, func(e map[string]any) bool { return e["stream"] == "yes" })
	if aviso := fmt.Sprint(e["aviso"]); c != 200 || e["estado"] != float64(200) || !strings.Contains(aviso, "insecure") || !strings.Contains(aviso, "error") {
		t.Fatalf("pull ajeno en streaming: %d, evento %v", c, e)
	}
	c, _ = post(t, ts.URL+"/api/create", `{"model":"nuevo","from":"no-existe:1b","stream":false}`, nil)
	e = conEvento(t, ruta, evCreate, nil)
	if c != 404 || e["estado"] != float64(404) {
		t.Fatalf("create desde un modelo que no existe: %d, evento %v", c, e)
	}
	c, _ = post(t, ts.URL+"/api/create", `{"model":"malo2","files":{"x.gguf":"../../../etc/shadow"}}`, nil)
	e = conEvento(t, ruta, evCreate, func(e map[string]any) bool { return e["modelo"] == "malo2" })
	if c != 400 || e["estado"] != float64(400) {
		t.Fatalf("create con recorrido: %d, evento %v", c, e)
	}
}

// TestCORS: como la capa CORS de Ollama: un Origin ajeno recibe 403 sin
// cuerpo (y queda apuntado); uno de la lista, sus cabeceras; el preflight, 204.
func TestCORS(t *testing.T) {
	_, ts, ruta := servidorPrueba(t, "")
	c, b, h := pedir(t, http.MethodGet, ts.URL+"/api/tags", "", map[string]string{"Origin": "http://evil.example", "Authorization": "Bearer sk-proj-desde-web"})
	if c != 403 || b != "" || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("Origin ajeno: %d %q %v", c, b, h)
	}
	e := conEvento(t, ruta, evDiscovery, func(e map[string]any) bool { return e["estado"] == float64(403) })
	if e["origen"] != "http://evil.example" || e["aviso"] != avisoOrigen {
		t.Fatalf("evento del Origin ajeno: %v", e)
	}
	conEvento(t, ruta, evAuth, func(e map[string]any) bool { return e["password"] == "sk-proj-desde-web" })
	// Una ruta que no existe, con Origin ajeno: también 403 (el middleware va antes).
	if c, _, _ := pedir(t, http.MethodGet, ts.URL+"/no/existe", "", map[string]string{"Origin": "null"}); c != 403 {
		t.Fatalf("Origin null en una ruta que no existe: %d", c)
	}
	// Origin de la lista: responde y lo dice.
	c, _, h = pedir(t, http.MethodGet, ts.URL+"/api/tags", "", map[string]string{"Origin": "http://localhost:3000"})
	if c != 200 || h.Get("Access-Control-Allow-Origin") != "http://localhost:3000" || h.Get("Vary") != "Origin" {
		t.Fatalf("Origin permitido: %d %v", c, h)
	}
	// Preflight de un origen permitido: 204 con las cabeceras de gin-contrib/cors.
	c, b, h = pedir(t, http.MethodOptions, ts.URL+"/api/chat", "", map[string]string{"Origin": "vscode-webview://abc", "Access-Control-Request-Method": "POST"})
	if c != 204 || b != "" || h.Get("Access-Control-Allow-Origin") != "vscode-webview://abc" ||
		h.Get("Access-Control-Allow-Methods") != corsMetodos || h.Get("Access-Control-Max-Age") != "43200" ||
		!strings.HasPrefix(h.Get("Access-Control-Allow-Headers"), "Authorization,Content-Type") || len(h.Values("Vary")) != 3 {
		t.Fatalf("preflight: %d %q %v", c, b, h)
	}
	// Preflight de un origen ajeno: 403.
	if c, _, _ := pedir(t, http.MethodOptions, ts.URL+"/api/chat", "", map[string]string{"Origin": "https://evil.example"}); c != 403 {
		t.Fatalf("preflight ajeno: %d", c)
	}
	// El Origin del propio servidor no es CORS.
	c, _, h = pedir(t, http.MethodGet, ts.URL+"/api/tags", "", map[string]string{"Origin": ts.URL})
	if c != 200 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("Origin del propio servidor: %d %v", c, h)
	}
	for o, quiere := range map[string]bool{
		"http://localhost": true, "https://127.0.0.1:8443": true, "app://obsidian.md": true, "file://": true,
		"http://localhost.evil.example": false, "chrome-extension://abc": false, "http://192.168.1.10": false, "null": false,
	} {
		if origenPermitido(o) != quiere {
			t.Errorf("origenPermitido(%q) = %v", o, !quiere)
		}
	}
}

// TestCuerpoGotaAGota: un cuerpo que llega byte a byte no retiene la conexión
// más que el plazo: ni en /api/blobs (que lee con su ritmo mínimo) ni en una
// ruta que no lee el cuerpo (net/http lo descarta antes de responder).
func TestCuerpoGotaAGota(t *testing.T) {
	s, ts, ruta := servidorPrueba(t, "")
	s.plazo = 300 * time.Millisecond
	gotaAGota := func(metodo, url string) (int, time.Duration) {
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			for i := 0; i < 40; i++ {
				if _, err := pw.Write([]byte{'x'}); err != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
		req, _ := http.NewRequest(metodo, url, pr)
		req.ContentLength = 1000
		inicio := time.Now()
		resp, err := http.DefaultClient.Do(req)
		pr.CloseWithError(io.ErrClosedPipe)
		if err != nil {
			return 0, time.Since(inicio)
		}
		resp.Body.Close()
		return resp.StatusCode, time.Since(inicio)
	}
	c, dur := gotaAGota(http.MethodPost, ts.URL+"/api/blobs/sha256:"+strings.Repeat("0", 64))
	if dur > 2*time.Second {
		t.Fatalf("el blob gota a gota retiene la conexión %v", dur)
	}
	e := conEvento(t, ruta, evBlob, nil)
	if !strings.Contains(fmt.Sprint(e["aviso"]), "slow") || c != 400 {
		t.Fatalf("blob lento: %d, evento %v", c, e)
	}
	if _, dur := gotaAGota(http.MethodPost, ts.URL+"/api/tags"); dur > 2*time.Second {
		t.Fatalf("un cuerpo que nadie lee retiene la conexión %v", dur)
	}
	// Un JSON gota a gota: leer lo corta por plazo y, al responder, net/http
	// no se queda esperando el resto (el plazo vencido sigue puesto).
	c, dur = gotaAGota(http.MethodPost, ts.URL+"/api/chat")
	if dur > 2*time.Second || c != 400 {
		t.Fatalf("JSON gota a gota: %d tras %v", c, dur)
	}
	conEvento(t, ruta, evChat, func(e map[string]any) bool { return e["estado"] == float64(400) })
	if n := len(s.cuerpos); n != 0 {
		t.Fatalf("quedan %d plazas sin soltar", n)
	}
}

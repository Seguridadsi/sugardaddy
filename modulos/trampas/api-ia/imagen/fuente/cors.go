// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"strings"
)

// La capa CORS de Ollama: gin-contrib/cors con los orígenes de OLLAMA_ORIGINS,
// que por defecto son localhost, 127.0.0.1 y 0.0.0.0 (con cualquier puerto) y
// las apps de escritorio (app://, file://, tauri://, vscode-webview://,
// vscode-file://). Es lo que ve una web o una extensión que llama a Ollama
// desde el navegador: con un Origin ajeno, un 403 sin cuerpo (el error de
// siempre en los foros de Ollama); con uno de la lista, las cabeceras
// Access-Control-* y el 204 al preflight. Una trampa que aceptase cualquier
// origen se delataría ante un ataque desde el navegador (CSRF o DNS rebinding,
// CVE-2024-28224) o ante un escáner que mande Origin.

// origenesExactos y origenesPrefijo: los orígenes por defecto de Ollama
// (envconfig.AllowedOrigins), los de comodín como prefijo.
var (
	origenesExactos = []string{
		"http://localhost", "https://localhost",
		"http://127.0.0.1", "https://127.0.0.1",
		"http://0.0.0.0", "https://0.0.0.0",
	}
	origenesPrefijo = []string{
		"http://localhost:", "https://localhost:",
		"http://127.0.0.1:", "https://127.0.0.1:",
		"http://0.0.0.0:", "https://0.0.0.0:",
		"app://", "file://", "tauri://", "vscode-webview://", "vscode-file://",
	}
)

// Cabeceras del preflight, como las genera gin-contrib/cors con la
// configuración de Ollama (métodos por defecto, cabeceras de Ollama y de los
// SDK de OpenAI pasadas a forma canónica, 12 horas de caché).
const (
	corsMetodos   = "GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS"
	corsCabeceras = "Authorization,Content-Type,User-Agent,Accept,X-Requested-With,Openai-Beta," +
		"X-Stainless-Arch,X-Stainless-Async,X-Stainless-Custom-Poll-Interval,X-Stainless-Helper-Method," +
		"X-Stainless-Lang,X-Stainless-Os,X-Stainless-Package-Version,X-Stainless-Poll-Helper," +
		"X-Stainless-Retry-Count,X-Stainless-Runtime,X-Stainless-Runtime-Version,X-Stainless-Timeout"
	corsMaxAge = "43200"
)

// origenPermitido dice si Ollama, con su configuración por defecto, acepta
// ese Origin.
func origenPermitido(o string) bool {
	for _, e := range origenesExactos {
		if o == e {
			return true
		}
	}
	for _, p := range origenesPrefijo {
		if strings.HasPrefix(o, p) {
			return true
		}
	}
	return false
}

// cors aplica la capa CORS antes que nada (en Ollama va como middleware
// global, también para las rutas que no existen). Devuelve false si ya ha
// respondido: el 403 a un Origin ajeno o el 204 a un preflight. Lo apunta
// como descubrimiento con el Origin (o como recorrido, si la ruta lo es) y
// guarda la clave que traiga.
func (s *servidor) cors(w http.ResponseWriter, r *http.Request, trav bool) bool {
	o := r.Header.Get("Origin")
	// Sin Origin, o con el del propio servidor (un fetch desde su misma
	// página), no es una petición CORS.
	if o == "" || o == "http://"+r.Host || o == "https://"+r.Host {
		return true
	}
	permitido := origenPermitido(o)
	preflight := r.Method == http.MethodOptions
	if permitido && !preflight {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Vary", "Origin")
		return true
	}
	d := deCtx(r.Context())
	s.auth(d, r)
	id := evDiscovery
	if trav {
		id = evTraversal
	}
	ev := s.base(id, d, r)
	ev.Origen = recortar(o, maxCodOrigen)
	if trav {
		ev.Grave = graveTraversal
	}
	if !permitido {
		ev.Estado = http.StatusForbidden
		ev.Aviso = avisoOrigen
		s.reg.escribir(ev)
		w.WriteHeader(http.StatusForbidden)
		return false
	}
	ev.Estado = http.StatusNoContent
	s.reg.escribir(ev)
	h := w.Header()
	h.Set("Access-Control-Allow-Headers", corsCabeceras)
	h.Set("Access-Control-Allow-Methods", corsMetodos)
	h.Set("Access-Control-Max-Age", corsMaxAge)
	h.Set("Access-Control-Allow-Origin", o)
	h.Add("Vary", "Origin")
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	w.WriteHeader(http.StatusNoContent)
	return false
}

// avisoOrigen: lo que se apunta de una petición con un Origin ajeno.
const avisoOrigen = "browser request from a foreign origin (CORS): rejected with 403, like Ollama"

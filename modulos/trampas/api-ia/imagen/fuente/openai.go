// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
)

// Handlers de la capa compatible con OpenAI de Ollama (/v1). Mismas
// respuestas plantilla; los errores siguen el formato de esa capa (objeto
// error con message, type, param y code) y las respuestas llevan el
// "system_fingerprint" de Ollama.

const huellaSistema = "fp_ollama"

func (s *servidor) openaiModels(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, true) || !s.metodo(w, d, r, http.MethodGet) {
		return
	}
	s.descubre(d, r, http.StatusOK, "")
	data := []obj{}
	for _, m := range s.id.lista(s.reloj()) {
		data = append(data, modeloOpenAI(m))
	}
	escribirJSON(w, http.StatusOK, obj{{"object", "list"}, {"data", data}})
}

func (s *servidor) openaiModelUno(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, true) || !s.metodo(w, d, r, http.MethodGet) {
		return
	}
	nombre := strings.TrimPrefix(r.URL.Path, "/v1/models/")
	m, ok := s.id.resuelve(nombre, s.reloj())
	estado := http.StatusOK
	if !ok {
		estado = http.StatusNotFound
	}
	s.descubre(d, r, estado, nombre)
	if !ok {
		errorOpenAI(w, estado, fmt.Sprintf("model %q not found", recortar(nombre, 128)))
		return
	}
	escribirJSON(w, http.StatusOK, modeloOpenAI(m))
}

func modeloOpenAI(m modeloInstal) obj {
	dueno := "library"
	if base, _ := partirNombre(m.Nombre); strings.Contains(base, "/") {
		dueno = base[:strings.LastIndexByte(base, '/')]
	}
	return obj{{"id", m.Nombre}, {"object", "model"}, {"created", m.Modificado.Unix()}, {"owned_by", dueno}}
}

func (s *servidor) openaiChat(w http.ResponseWriter, r *http.Request) {
	s.openaiUso(w, r, evChat)
}

func (s *servidor) openaiCompletions(w http.ResponseWriter, r *http.Request) {
	s.openaiUso(w, r, evGenerate)
}

// openaiUso atiende /v1/chat/completions y /v1/completions.
func (s *servidor) openaiUso(w http.ResponseWriter, r *http.Request, id string) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, true) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
		// Lo que puede tener cualquier forma, en bruto (ver json.go).
		Prompt   json.RawMessage `json:"prompt"`
		Messages json.RawMessage `json:"messages"`
		Tools    json.RawMessage `json:"tools"`
	}
	pet, ok := s.leer(w, r, d, id, &p, true)
	if !ok {
		return
	}
	defer pet.soltar()

	var prompt, sistema string
	var mensajes int
	if id == evChat {
		prompt, sistema, mensajes = textoMensajes(p.Messages, "")
	} else {
		prompt = textoEntrada(p.Prompt)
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
		estado, msg = http.StatusBadRequest, fmt.Sprintf("%q does not support chat", recortar(p.Model, 128))
	}

	ev := s.base(id, d, r)
	ev.API = "openai"
	ev.Modelo = recortar(primero(p.Model, "(no model)"), maxCodModelo)
	ev.Prompt = recortar(prompt, maxCodPrompt)
	ev.Sistema = recortar(sistema, maxCodSistema)
	if nb > 0 {
		ev.PromptBytes, ev.PromptSHA256 = nb, hash
	}
	ev.Mensajes = mensajes
	ev.Herramientas = elementos(p.Tools, nil)
	ev.Grave = graveLlmjacking
	ev.Stream = siNo(p.Stream)
	ev.Estado = estado
	if pet.grande {
		ev.Aviso = s.avisoGrande()
	}
	saldo := saldoBien
	if estado == http.StatusOK {
		saldo = s.cobrar(&ev, prompt)
	}
	s.reg.escribir(ev)
	pet.soltar()

	if estado != http.StatusOK {
		errorOpenAI(w, estado, msg)
		return
	}
	if saldo != saldoBien {
		s.fallarSaldo(w, r, "openai", saldo)
		return
	}
	s.id.usar(m, ahora)

	modelo := recortar(p.Model, maxCodModelo)
	respuesta := respuestaFalsa(prompt, hash)
	trozos := trocear(respuesta)
	_, entrada, salida := s.metricas(nb, len(trozos))
	creado := ahora.UTC().Unix()
	// Ollama numera así sus respuestas compatibles con OpenAI.
	cmplID := fmt.Sprintf("chatcmpl-%d", rand.IntN(999))
	if id != evChat {
		cmplID = fmt.Sprintf("cmpl-%d", rand.IntN(999))
	}
	uso := obj{{"prompt_tokens", entrada}, {"completion_tokens", salida}, {"total_tokens", entrada + salida}}

	if p.Stream {
		var objs []obj
		for _, t := range trozos {
			objs = append(objs, fragmentoOpenAI(cmplID, modelo, creado, id, t, nil))
		}
		fin := "stop"
		objs = append(objs, fragmentoOpenAI(cmplID, modelo, creado, id, "", &fin))
		s.streamSSE(w, r, objs)
		return
	}
	if id == evChat {
		escribirJSON(w, http.StatusOK, obj{
			{"id", cmplID}, {"object", "chat.completion"}, {"created", creado}, {"model", modelo},
			{"system_fingerprint", huellaSistema},
			{"choices", []obj{{{"index", 0}, {"message", obj{{"role", "assistant"}, {"content", respuesta}}}, {"finish_reason", "stop"}}}},
			{"usage", uso},
		})
		return
	}
	escribirJSON(w, http.StatusOK, obj{
		{"id", cmplID}, {"object", "text_completion"}, {"created", creado}, {"model", modelo},
		{"system_fingerprint", huellaSistema},
		{"choices", []obj{{{"text", respuesta}, {"index", 0}, {"finish_reason", "stop"}}}},
		{"usage", uso},
	})
}

// fragmentoOpenAI: un trozo de una respuesta en streaming, con el orden de
// campos de la capa compatible con OpenAI de Ollama.
func fragmentoOpenAI(id, modelo string, creado int64, tipo, texto string, fin *string) obj {
	if tipo == evChat {
		return obj{{"id", id}, {"object", "chat.completion.chunk"}, {"created", creado}, {"model", modelo},
			{"system_fingerprint", huellaSistema},
			{"choices", []obj{{{"index", 0}, {"delta", obj{{"role", "assistant"}, {"content", texto}}}, {"finish_reason", fin}}}}}
	}
	return obj{{"id", id}, {"object", "text_completion"}, {"created", creado},
		{"choices", []obj{{{"text", texto}, {"index", 0}, {"finish_reason", fin}}}},
		{"model", modelo}, {"system_fingerprint", huellaSistema}}
}

func (s *servidor) openaiEmbeddings(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, true) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Model string          `json:"model"`
		Input json.RawMessage `json:"input"`
	}
	pet, ok := s.leer(w, r, d, evEmbed, &p, true)
	if !ok {
		return
	}
	defer pet.soltar()
	texto, n, primeras := entradas(p.Input, maxVectores)
	nb, hash := huellaPrompt(texto)
	m, existe := s.id.resuelve(p.Model, s.reloj())
	estado := http.StatusOK
	var msg string
	switch {
	case pet.err != nil:
		estado, msg = http.StatusBadRequest, pet.err.Error()
	case n == 0:
		estado, msg = http.StatusBadRequest, "invalid input"
	case !existe:
		estado, msg = http.StatusNotFound, fmt.Sprintf("model %q not found, try pulling it first", recortar(p.Model, 128))
	}
	ev := s.base(evEmbed, d, r)
	ev.API = "openai"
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
		errorOpenAI(w, estado, msg)
		return
	}
	s.id.usar(m, s.reloj())
	// Los vectores se escriben al vuelo, uno a uno, con tope de cuántos.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"object":"list","data":[`))
	for i, e := range primeras {
		if i > 0 {
			_, _ = w.Write([]byte{','})
		}
		_, h := huellaPrompt(e)
		v, _ := json.Marshal(vectorFalso(h, m.Embedding))
		_, _ = fmt.Fprintf(w, `{"object":"embedding","embedding":%s,"index":%d}`, v, i)
	}
	modelo, _ := json.Marshal(recortar(p.Model, maxCodModelo))
	_, tok, _ := s.metricas(nb, 0)
	_, _ = fmt.Fprintf(w, `],"model":%s,"usage":{"prompt_tokens":%d,"total_tokens":%d}}`, modelo, tok, tok)
}

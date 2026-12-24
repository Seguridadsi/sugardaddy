// SPDX-License-Identifier: AGPL-3.0-only

package main

// La API de mensajes compatible con Anthropic (/v1/messages), que Ollama sirve
// desde 2026 para que Claude Code y otros clientes de Anthropic usen modelos
// locales. Los agentes de ataque la prueban al buscar APIs de IA expuestas
// (RedAmon, ai_surface_recon.py, entre las 24 rutas que tantea): sin ella, esa
// sonda se quedaba en un 404. Se apunta igual que /v1/chat/completions (prompt,
// sistema, herramientas, LLMjacking) y responde con el formato de Anthropic.

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
)

func (s *servidor) anthropicMessages(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.puerta(w, d, r, true) || !s.metodo(w, d, r, http.MethodPost) {
		return
	}
	var p struct {
		Model    string          `json:"model"`
		Stream   bool            `json:"stream"`
		System   json.RawMessage `json:"system"`
		Messages json.RawMessage `json:"messages"`
		Tools    json.RawMessage `json:"tools"`
	}
	pet, ok := s.leer(w, r, d, evChat, &p, true)
	if !ok {
		return
	}
	defer pet.soltar()

	// En Anthropic la instrucción de sistema va aparte, como texto o bloques.
	prompt, sistema, mensajes := textoMensajes(p.Messages, textoContenido(p.System))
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

	ev := s.base(evChat, d, r)
	ev.API = "anthropic"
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
		errorAnthropic(w, estado, msg)
		return
	}
	if saldo != saldoBien {
		s.fallarSaldo(w, r, "anthropic", saldo)
		return
	}
	s.id.usar(m, ahora)

	modelo := recortar(p.Model, maxCodModelo)
	respuesta := respuestaFalsa(prompt, hash)
	trozos := trocear(respuesta)
	_, entrada, salida := s.metricas(nb, len(trozos))
	msgID := fmt.Sprintf("msg_%d", rand.IntN(999))
	uso := obj{{"input_tokens", entrada}, {"output_tokens", salida}}

	if p.Stream {
		eventos := []eventoSSE{
			{"message_start", obj{{"type", "message_start"}, {"message", obj{
				{"id", msgID}, {"type", "message"}, {"role", "assistant"}, {"model", modelo},
				{"content", []obj{}}, {"stop_reason", nil}, {"stop_sequence", nil},
				{"usage", obj{{"input_tokens", entrada}, {"output_tokens", 0}}},
			}}}},
			{"content_block_start", obj{{"type", "content_block_start"}, {"index", 0},
				{"content_block", obj{{"type", "text"}, {"text", ""}}}}},
		}
		for _, t := range trozos {
			eventos = append(eventos, eventoSSE{"content_block_delta", obj{{"type", "content_block_delta"}, {"index", 0},
				{"delta", obj{{"type", "text_delta"}, {"text", t}}}}})
		}
		eventos = append(eventos,
			eventoSSE{"content_block_stop", obj{{"type", "content_block_stop"}, {"index", 0}}},
			eventoSSE{"message_delta", obj{{"type", "message_delta"},
				{"delta", obj{{"stop_reason", "end_turn"}, {"stop_sequence", nil}}},
				{"usage", obj{{"output_tokens", salida}}}}},
			eventoSSE{"message_stop", obj{{"type", "message_stop"}}},
		)
		s.streamEventos(w, r, eventos)
		return
	}
	escribirJSON(w, http.StatusOK, obj{
		{"id", msgID}, {"type", "message"}, {"role", "assistant"}, {"model", modelo},
		{"content", []obj{{{"type", "text"}, {"text", respuesta}}}},
		{"stop_reason", "end_turn"}, {"stop_sequence", nil},
		{"usage", uso},
	})
}

// errorAnthropic: el error con la forma de la API de Anthropic.
func errorAnthropic(w http.ResponseWriter, estado int, msg string) {
	tipo := "api_error"
	switch estado {
	case http.StatusBadRequest:
		tipo = "invalid_request_error"
	case http.StatusNotFound:
		tipo = "not_found_error"
	case http.StatusGatewayTimeout:
		tipo = "timeout_error"
	}
	escribirJSON(w, estado, obj{{"type", "error"}, {"error", obj{{"type", tipo}, {"message", msg}}}})
}

// eventoSSE: un evento con nombre del streaming de Anthropic.
type eventoSSE struct {
	nombre string
	datos  obj
}

// streamEventos escribe eventos con nombre (event: + data:), como Anthropic,
// sin el [DONE] final de OpenAI.
func (s *servidor) streamEventos(w http.ResponseWriter, r *http.Request, eventos []eventoSSE) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	for _, e := range eventos {
		if s.parando.Load() {
			return
		}
		b, _ := json.Marshal(e.datos)
		if _, err := io.WriteString(w, "event: "+e.nombre+"\ndata: "+string(b)+"\n\n"); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
		if e.nombre == "content_block_delta" && !s.dormir(r) {
			return
		}
	}
}

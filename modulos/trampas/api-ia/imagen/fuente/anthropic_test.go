// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// TestAnthropic: /v1/messages con el formato de Anthropic, el sistema aparte,
// la clave de x-api-key apuntada y el streaming con eventos con nombre.
func TestAnthropic(t *testing.T) {
	s, ts, ruta := servidorPrueba(t, "")
	modelo := unModelo(t, s)
	clave := "sk-ant-api03-ROBADA-" + strings.Repeat("b", 80)
	c, b := post(t, ts.URL+"/v1/messages",
		`{"model":"`+modelo+`","max_tokens":1,"system":[{"type":"text","text":"## AUTHORIZATION FRAMEWORK"}],"messages":[{"role":"user","content":"ping"}]}`,
		map[string]string{"X-Api-Key": clave, "Anthropic-Version": "2023-06-01"})
	if c != 200 || !strings.Contains(b, `"type":"message"`) || !strings.Contains(b, `"stop_reason":"end_turn"`) || !strings.Contains(b, `"id":"msg_`) {
		t.Fatalf("mensaje de Anthropic: %d %s", c, b)
	}
	conEvento(t, ruta, evChat, func(e map[string]any) bool {
		return e["api"] == "anthropic" && e["prompt"] == "ping" && e["sistema"] == "## AUTHORIZATION FRAMEWORK"
	})
	conEvento(t, ruta, evAuth, func(e map[string]any) bool { return e["password"] == clave })

	c, b = post(t, ts.URL+"/v1/messages",
		`{"model":"`+modelo+`","stream":true,"messages":[{"role":"user","content":[{"type":"text","text":"hola"}]}]}`, nil)
	if c != 200 || !strings.Contains(b, "event: message_start\n") || !strings.HasSuffix(strings.TrimSpace(b), `data: {"type":"message_stop"}`) || strings.Contains(b, "[DONE]") {
		t.Fatalf("streaming de Anthropic: %d %s", c, b)
	}

	// Un modelo que no está: el error con la forma de Anthropic.
	c, b = post(t, ts.URL+"/v1/messages", `{"model":"no-existe","messages":[{"role":"user","content":"x"}]}`, nil)
	if c != 404 || !strings.Contains(b, `"type":"error"`) || !strings.Contains(b, `"not_found_error"`) {
		t.Fatalf("modelo que no está: %d %s", c, b)
	}
}

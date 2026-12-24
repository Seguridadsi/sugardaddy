// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

// TestLecturaAcotadaJSON: lo que se saca de los campos en bruto coincide con
// lo que daría encoding/json, también con escapes y pares sustitutos.
func TestLecturaAcotadaJSON(t *testing.T) {
	for _, c := range []string{
		`"hola"`, `"con \"comillas\" y \\barra\\ y \/"`, `"línea\nnueva\ttab\r\b\f"`,
		`"\u00f1and\u00FA"`, `"\ud83d\ude00 cara"`, `"ñandú directo"`, `"suelto \ud83d fin"`, `"\u0000nulo"`, `""`,
	} {
		var quiere string
		if err := json.Unmarshal([]byte(c), &quiere); err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		got, ok := cadena([]byte(c))
		if !ok || got != quiere {
			t.Errorf("cadena(%s) = %q, encoding/json da %q", c, got, quiere)
		}
	}
	if _, ok := cadena([]byte(`123`)); ok {
		t.Error("un número no es una cadena")
	}

	prompt, sys, n := textoMensajes(json.RawMessage(`[
		{"role":"system","content":"eres un pentester"},
		{"ROLE":"user","content":[{"type":"text","text":"parte uno"},{"type":"image_url","image_url":{"url":"data:"}},{"text":"parte \u0064os"}]},
		1, null, "x", {"content":{"a":[1,2,{"text":"no"}]}},
		{"r\u006fle":"user","content":"\u00faltima"}
	]`), "")
	if sys != "eres un pentester" || prompt != "parte uno\nparte dos\núltima" || n != 7 {
		t.Fatalf("textoMensajes: %q %q %d", prompt, sys, n)
	}
	if got := textoEntrada(json.RawMessage(`["a", 1, {"b":"c"}, "d"]`)); got != "a\nd" {
		t.Fatalf("textoEntrada de una lista: %q", got)
	}
	if got := textoEntrada(json.RawMessage(`"solo"`)); got != "solo" {
		t.Fatalf("textoEntrada de una cadena: %q", got)
	}
	texto, cuantas, primeras := entradas(json.RawMessage(`["uno","dos","tres"]`), 2)
	if texto != "uno\ndos\ntres" || cuantas != 3 || len(primeras) != 2 {
		t.Fatalf("entradas: %q %d %v", texto, cuantas, primeras)
	}
	if n := elementos([]byte(` [ {}, [], "a,]", {"x":"]"}, 1e5, true, null ] `), nil); n != 7 {
		t.Fatalf("elementos cuenta %d", n)
	}
	var pares []string
	paresTexto(json.RawMessage(`{"a":"1","b\u002e\u002e":"\u002e./x","c":{"d":"e"},"e":2}`), func(k, v string) { pares = append(pares, k+"="+v) })
	if strings.Join(pares, ",") != "a=1,b..=../x,c=,e=" {
		t.Fatalf("paresTexto: %v", pares)
	}
	for _, raro := range []string{"", "null", "{}", "[]", `"no-es-lista"`, "42"} {
		if p, s, n := textoMensajes(json.RawMessage(raro), ""); p != "" || s != "" || n != 0 {
			t.Fatalf("textoMensajes(%q) = %q %q %d", raro, p, s, n)
		}
	}
}

// TestLecturaAcotadaMalformada: con entradas rotas, truncadas, anidadas sin
// fin o enormes, los recorridos ni entran en pánico ni se quedan en bucle, y lo
// que devuelven nunca pasa del tamaño de la entrada.
func TestLecturaAcotadaMalformada(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 9))
	piezas := []string{"[", "]", "{", "}", ",", ":", `"`, `\`, `\u`, `\ud83d`, "a", "1", " ", "null", `"text"`, `"role"`, `"content"`}
	casos := []string{
		strings.Repeat("[", 200000), strings.Repeat("{", 200000), strings.Repeat(`"`, 100001),
		`["abc`, `[{"role":"user","content":"x`, `{"a":`, `{"a"`, `{"a":"b",`, `[1,`, `[,,,]`, `{:}`,
		`"` + strings.Repeat(`\`, 100001), `"\u12`, `"\uZZZZ"`, `"\ud800\u0041"`,
		"[" + strings.Repeat(`"é\n",`, 30000) + `""]`,
	}
	for i := 0; i < 3000; i++ {
		var sb strings.Builder
		for j := r.IntN(40); j >= 0; j-- {
			sb.WriteString(piezas[r.IntN(len(piezas))])
		}
		casos = append(casos, sb.String())
	}
	for _, c := range casos {
		b := []byte(c)
		elementos(b, func([]byte) {})
		campos(b, func(_, _ []byte) bool { return true })
		if p, s, _ := textoMensajes(b, ""); len(p)+len(s) > len(b) {
			t.Fatalf("textoMensajes devuelve más de lo que entra: %q", c[:min(len(c), 40)])
		}
		if txt, _, _ := entradas(b, 64); len(txt) > len(b) {
			t.Fatalf("entradas devuelve más de lo que entra: %q", c[:min(len(c), 40)])
		}
		if s, _ := cadena(b); len(s) > len(b) {
			t.Fatalf("cadena devuelve más de lo que entra: %q", c[:min(len(c), 40)])
		}
		paresTexto(b, func(_, _ string) {})
		_ = textoContenido(b)
	}
}

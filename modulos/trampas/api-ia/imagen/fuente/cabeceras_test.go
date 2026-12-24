// SPDX-License-Identifier: AGPL-3.0-only

package main

// Pieza COPIADA tal cual junto a cabeceras.go (copias-identicas.spec.ts).

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestNombresCabecerasMinusculasSinRepetirYOrdenados(t *testing.T) {
	h := http.Header{}
	h.Set("User-Agent", "curl/8")
	h.Set("X-ARTX-KEY", "secreto-que-no-se-guarda")
	h.Add("Accept", "*/*")
	h.Add("accept", "text/html")
	got := nombresCabeceras(h)
	if got != "accept,user-agent,x-artx-key" {
		t.Fatalf("nombres = %q", got)
	}
	if strings.Contains(got, "secreto") {
		t.Fatalf("se ha colado un valor: %q", got)
	}
}

func TestNombresCabecerasDeMapaPlano(t *testing.T) {
	// Como lo guardan las trampas que leen HTTP a mano.
	m := map[string]string{"x-implant-token": "t", "Content-Type": "a", "content-type": "b"}
	if got := nombresCabeceras(m); got != "content-type,x-implant-token" {
		t.Fatalf("nombres = %q", got)
	}
	if got := nombresCabeceras(map[string]string{}); got != "" {
		t.Fatalf("sin cabeceras = %q", got)
	}
}

func TestNombresCabecerasTopes(t *testing.T) {
	h := http.Header{}
	for i := 0; i < 200; i++ {
		h.Set(fmt.Sprintf("X-Relleno-%03d-%s", i, strings.Repeat("a", 30)), "v")
	}
	h.Set("X-"+strings.Repeat("b", 200), "v")
	h.Set("Mal Nombre", "v")
	h.Set("Con\nSalto", "v")
	got := nombresCabeceras(h)
	if len(got) > maxBytesCabeceras {
		t.Fatalf("pasa del tope: %d bytes", len(got))
	}
	partes := strings.Split(got, ",")
	if len(partes) > maxNombresCabecera {
		t.Fatalf("pasa del tope de nombres: %d", len(partes))
	}
	for _, p := range partes {
		if len(p) > maxNombreCabecera || strings.ContainsAny(p, " \n") {
			t.Fatalf("nombre que no vale: %q", p)
		}
	}
}

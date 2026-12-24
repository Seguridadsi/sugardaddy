// SPDX-License-Identifier: AGPL-3.0-only

package consola

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestProblemaDeCompatibilidad(t *testing.T) {
	casos := []struct {
		c       Compatibilidad
		version string
		quiero  string
	}{
		{Compatibilidad{}, "0.33.16", ""},
		{Compatibilidad{1, "0.33.16"}, "0.33.16", ""},
		{Compatibilidad{1, "0.33.16"}, "0.33.17", ""},
		{Compatibilidad{1, "0.33.16"}, "0.34.0", ""},
		{Compatibilidad{1, "0.33.16"}, "1.0.0", ""},
		{Compatibilidad{1, "0.33.16"}, "0.33.15", CompatVersionBaja},
		{Compatibilidad{1, "0.33.16"}, "0.9.99", CompatVersionBaja},
		{Compatibilidad{1, "0.33.16"}, "dev", ""},
		{Compatibilidad{1, "0.33.16"}, "", ""},
		{Compatibilidad{2, "0.33.16"}, "0.33.16", CompatProtocoloOtro},
		{Compatibilidad{2, "0.33.16"}, "0.1.0", CompatProtocoloOtro},
		{Compatibilidad{0, "0.33.16"}, "0.33.0", CompatVersionBaja},
	}
	for _, k := range casos {
		if got := k.c.Problema(k.version); got != k.quiero {
			t.Errorf("%+v con %q: %q, quería %q", k.c, k.version, got, k.quiero)
		}
	}
}

func TestCabecerasHostilesSeIgnoran(t *testing.T) {
	malas := []struct{ proto, min string }{
		{"abc", "x.y.z"},
		{"-1", "1.2"},
		{"1e3", "1.2.3.4"},
		{"٣", "1.2.3; rm -rf"},
		{"99999999999999999999", "99999999.1.1"},
		{strings.Repeat("1", 100), strings.Repeat("1", 5000) + ".0.0"},
		{" 1", "1.2.3\n"},
		{"x", "1.2.3-" + strings.Repeat("a", 100)},
		{"", ""},
	}
	for _, m := range malas {
		h := http.Header{}
		h.Set("Sugardaddy-Protocol", m.proto)
		h.Set("Sugardaddy-Min-Version", m.min)
		if c := leerCompatibilidad(h); c != (Compatibilidad{}) {
			t.Errorf("%q/%q no se ignoró: %+v", m.proto, m.min, c)
		}
	}
	h := http.Header{}
	h.Set("Sugardaddy-Protocol", "1")
	h.Set("Sugardaddy-Min-Version", "0.33.16")
	if c := leerCompatibilidad(h); c != (Compatibilidad{1, "0.33.16"}) {
		t.Fatalf("válidas mal leídas: %+v", c)
	}
}

// El plan sigue funcionando aunque el sensor sea más viejo que la mínima, y las
// cabeceras también se leen en el 304.
func TestPlanLeeCompatibilidadTambienEnElNoModificado(t *testing.T) {
	var segunda bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Sugardaddy-Protocol", "1")
		w.Header().Set("Sugardaddy-Min-Version", "0.33.16")
		if segunda {
			w.Header().Set("Sugardaddy-Min-Version", "0.40.0")
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"a"`)
		_, _ = w.Write([]byte(`{"trampas":[]}`))
	}))
	defer srv.Close()
	c := Nuevo(srv.URL, "tok")
	c.Version = "0.33.10"
	if _, err := c.Plan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := c.ProblemaDeCompatibilidad(); got != CompatVersionBaja {
		t.Fatalf("200: %q", got)
	}
	c.Version = "0.33.20"
	if c.ProblemaDeCompatibilidad() != "" {
		t.Fatal("0.33.20 no debería dar problema")
	}
	segunda = true
	if _, err := c.Plan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := c.ProblemaDeCompatibilidad(); got != CompatVersionBaja || c.Compatibilidad().Minima != "0.40.0" {
		t.Fatalf("304: %q %+v", got, c.Compatibilidad())
	}
}

// La consola descarta el motivo de un hecho que no case con CODIGO
// (paquetes/contrato/src/capacidades.ts): solo minúsculas, cifras y guiones. Con
// «versionBajoMinimo» el aviso llegaba sin motivo (visto de punta a punta, 2026-12-06).
func TestLosMotivosCasanConElContratoDeHechos(t *testing.T) {
	codigo := regexp.MustCompile(`^[a-z][a-z0-9-]*\.[a-z0-9-]+(\.[a-z0-9-]+)*$`)
	for _, m := range []string{CompatVersionBaja, CompatProtocoloOtro} {
		if !codigo.MatchString(m) || len(m) > 64 {
			t.Errorf("el motivo %q no pasaría el filtro de la consola", m)
		}
	}
}

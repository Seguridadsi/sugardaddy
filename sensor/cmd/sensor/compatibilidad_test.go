// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/consola"
	"github.com/kinomakino/sugardaddy/sensor/internal/estado"
	"github.com/kinomakino/sugardaddy/sensor/internal/motor"
)

// Un sensor por debajo de la mínima de la consola lo informa en sus hechos
// (campo aditivo) y sigue recibiendo el plan.
func TestHechoDeCompatibilidadSoloSiNoCuadra(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Sugardaddy-Protocol", "1")
		w.Header().Set("Sugardaddy-Min-Version", "0.33.16")
		_, _ = w.Write([]byte(`{"trampas":[]}`))
	}))
	defer srv.Close()
	c := consola.Nuevo(srv.URL, "t")
	s := &sensor{consola: c, estado: &estado.Estado{}}
	c.Version = "0.33.16"
	if _, err := c.Plan(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, hay := s.hechos()["sensor.compatibilidad"]; hay {
		t.Fatal("un sensor que cumple no debe informar nada")
	}
	c.Version = "0.33.1"
	h, _ := s.hechos()["sensor.compatibilidad"].(*motor.Hecho)
	if h == nil || h.Valor || h.Motivo != consola.CompatVersionBaja {
		t.Fatalf("hecho: %+v", h)
	}
}

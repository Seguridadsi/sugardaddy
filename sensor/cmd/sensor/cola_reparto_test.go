// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// C65 (auditoría 2026-11-27): una trampa que escribe mucho llena la cola, pero no deja a
// las demás del mismo sensor solo con resúmenes: lo suyo sigue entrando uno a uno.
func TestUnaTrampaQueInundaNoDejaSinSitioALasDemas(t *testing.T) {
	conDiscoLibre(t, 0) // tope: 1 MB
	// La consola está sana: recoge una entrega por vuelta (bytesPorEntrega), menos de lo
	// que escribe la que inunda.
	cf := &consolaFalsa{}
	s, inunda := sensorDeCola(t, cf)
	victima := trampaDeCola()
	victima.ID = "t2"
	s.plan.Trampas = append(s.plan.Trampas, victima)
	dir := filepath.Join(s.opc.Datos, "registros", "t2")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	registroVictima := filepath.Join(dir, "cowrie.json")
	escritos := 0
	for v := 0; v < 20; v++ {
		escribirEventosDe(t, inunda, v*1000, 1000, 1000) // ~1 MB por vuelta
		escribirEventos(t, registroVictima, v*10, 10)
		escritos += 10
		s.leer()
		s.pausa = time.Time{}
		s.entregar(context.Background())
		if tamCola(s) > colaMin {
			t.Fatalf("la cola pasa de su tope: %d", tamCola(s))
		}
	}
	entregarTodo(t, s)
	llegan := 0
	for _, e := range cf.eventos(t) {
		if e.Trampa.ID == "t2" && e.Detalle["codigo"] != "cola.llena" {
			llegan++
		}
	}
	if llegan != escritos {
		t.Fatalf("de la trampa que no inunda llegan %d de %d eventos uno a uno", llegan, escritos)
	}
	if s.descartes["t1"] == nil || s.descartes["t2"] != nil {
		t.Fatalf("solo se descarta de la que inunda: %v", s.descartes)
	}
}

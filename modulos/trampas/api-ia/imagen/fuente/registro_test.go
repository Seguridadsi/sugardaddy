// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// relojFijo devuelve un reloj controlable para las pruebas del registro.
func relojFijo(t *time.Time) func() time.Time {
	return func() time.Time { return *t }
}

func contarEventos(ruta, id string) (n int) {
	f, err := os.Open(ruta)
	if err != nil {
		return 0
	}
	defer f.Close()
	b := make([]byte, 1<<20)
	leido, _ := f.Read(b)
	for _, l := range strings.Split(string(b[:leido]), "\n") {
		if strings.Contains(l, `"eventid":"`+id+`"`) {
			n++
		}
	}
	return
}

// TestTopeDiarioAcotado: por mucho que escriba un atacante, el fichero no pasa
// del tope diario.
func TestTopeDiarioAcotado(t *testing.T) {
	ruta := t.TempDir() + "/ia.json"
	ahora := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	topeDia := int64(40000)
	reg, err := nuevoRegistrador(ruta, topeDia, time.Minute, relojFijo(&ahora))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.cerrar()
	for i := 0; i < 20000; i++ {
		reg.escribir(evento{EventID: evChat, SrcIP: "198.51.100.7", Prompt: strings.Repeat("x", 200), Grave: graveLlmjacking})
	}
	fi, _ := os.Stat(ruta)
	if fi.Size() > topeDia {
		t.Fatalf("el registro pasó del tope: %d > %d", fi.Size(), topeDia)
	}
	// Y aun así dejó constancia de que se calla algo.
	reg.tic()
	if contarEventos(ruta, evLogTope)+contarEventos(ruta, evLogOmitidos) == 0 {
		t.Fatal("no avisó de que se está callando eventos")
	}
}

// TestPrimerosDeCadaTipo: con la bolsa de la hora llena por otras IP, los dos
// primeros eventos de cada tipo de una IP nueva siguen entrando; el tercero no.
func TestPrimerosDeCadaTipo(t *testing.T) {
	ruta := t.TempDir() + "/ia.json"
	ahora := time.Date(2026, 10, 17, 0, 30, 0, 0, time.UTC)
	reg, err := nuevoRegistrador(ruta, 200000, time.Minute, relojFijo(&ahora))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.cerrar()
	for ip := 0; ip < 12; ip++ {
		for i := 0; i < 50; i++ {
			reg.escribir(evento{EventID: evDiscovery, SrcIP: fmt.Sprintf("198.51.100.%d", ip), UserAgent: strings.Repeat("u", 200)})
		}
	}
	if reg.admite("203.0.113.50", bolsaGeneral, ahora) != motivoCupoHora {
		t.Fatal("la bolsa general de la hora debería estar llena")
	}
	for i := 0; i < 3; i++ {
		reg.escribir(evento{EventID: evDiscovery, SrcIP: "203.0.113.50", UserAgent: fmt.Sprintf("marca-%d", i)})
	}
	b, _ := os.ReadFile(ruta)
	if !strings.Contains(string(b), "marca-0") || !strings.Contains(string(b), "marca-1") {
		t.Fatal("los primeros de la IP nueva no se apuntaron")
	}
	if strings.Contains(string(b), "marca-2") {
		t.Fatal("el tercero no debería entrar")
	}
	// Y el primer pull de una IP que solo ha mandado prompts entra siempre.
	reg.escribir(evento{EventID: evPull, SrcIP: "198.51.100.1", Modelo: "../../etc/passwd", Grave: graveTraversal})
	if contarEventos(ruta, evPull) == 0 {
		t.Fatal("el primer evento grave de la IP no se apuntó")
	}
}

// TestNoPanic: eventos raros no tumban el registro.
func TestNoPanic(t *testing.T) {
	ruta := t.TempDir() + "/ia.json"
	ahora := time.Now().UTC()
	reg, err := nuevoRegistrador(ruta, 0, time.Minute, relojFijo(&ahora)) // sin tope
	if err != nil {
		t.Fatal(err)
	}
	defer reg.cerrar()
	reg.escribir(evento{})
	reg.escribir(evento{EventID: "ia.desconocido", SrcIP: "no-ip"})
	reg.escribir(evento{EventID: evChat, Prompt: strings.Repeat("ñ", 100000)})
	reg.tic()
	reg.resumirAhora()
}

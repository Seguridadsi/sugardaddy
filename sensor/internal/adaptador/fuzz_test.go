// SPDX-License-Identifier: AGPL-3.0-only

package adaptador

import (
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// FuzzAdaptar: la línea de eventos la escribe el atacante (lo que escribe en la trampa llega al
// registro nativo). Nunca un pánico, y lo que sale cumple los topes y las formas que la consola da por supuestas.
//
//	go test ./internal/adaptador -run xxx -fuzz FuzzAdaptar -fuzztime 60s
func FuzzAdaptar(f *testing.F) {
	var m plan.Manifiesto
	datos, err := os.ReadFile("testdata/cowrie.manifiesto.json")
	if err != nil {
		f.Fatal(err)
	}
	if err := json.Unmarshal(datos, &m); err != nil {
		f.Fatal(err)
	}
	s := plan.TrampaPlan{ID: "ssh-backup", Manifiesto: m}
	if l, err := os.ReadFile("testdata/cowrie.jsonl"); err == nil {
		f.Add(l)
	}
	f.Add([]byte(`{"eventid":"cowrie.login.failed","timestamp":"2026-01-02T03:04:05.678Z","src_ip":"203.0.113.9","src_port":4444,"username":"root"}`))
	f.Add([]byte(`{"timestamp":1e308,"src_ip":"::ffff:1.2.3.4","src_port":-0}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, linea []byte) {
		ev, err := Adaptar("s1", s, linea)
		if err != nil {
			return
		}
		if ev.ID == "" || ev.Version != 2 {
			t.Fatalf("evento sin id o versión: %+v", ev)
		}
		if ev.Origen.IP != "" && net.ParseIP(ev.Origen.IP) == nil {
			t.Fatalf("IP de origen no válida: %q", ev.Origen.IP)
		}
		if ev.Origen.Puerto < 0 || ev.Origen.Puerto > 65535 {
			t.Fatalf("puerto fuera de rango: %d", ev.Origen.Puerto)
		}
		if _, err := time.Parse(time.RFC3339Nano, ev.Cuando); err != nil {
			t.Fatalf("fecha que no es RFC 3339: %q", ev.Cuando)
		}
		if len(ev.Origen.Usuario) > maxTexto || len(ev.Origen.Equipo) > maxTexto || len(ev.Crudo) > maxCrudo {
			t.Fatalf("texto sin recortar: %d %d %d", len(ev.Origen.Usuario), len(ev.Origen.Equipo), len(ev.Crudo))
		}
		if !utf8.ValidString(ev.Origen.Usuario) && utf8.ValidString(string(linea)) {
			t.Fatalf("recortar partió un carácter: %q", ev.Origen.Usuario)
		}
		if _, err := json.Marshal(ev); err != nil {
			t.Fatalf("el evento no se puede serializar: %v", err)
		}
	})
}

// Regresión (hallada con el fuzzer): una marca de tiempo desmesurada daba un año de nueve cifras o
// negativo, que no es RFC 3339.
func TestFechaFueraDeRangoSeRechaza(t *testing.T) {
	for _, v := range []any{1e300, 1e16, 9.9e14, float64(-1), "1e300", "Inf", "NaN", "10000-01-01T00:00:00Z", "0000-01-01T00:00:00Z", "1969-12-31T23:59:59Z"} {
		if d, err := fecha(v); err == nil {
			t.Errorf("%v: se aceptó %v", v, d)
		}
	}
	for _, v := range []any{1700000000.0, 1700000000123.0, "2026-01-02T03:04:05Z", "9999-12-31T23:59:59Z"} {
		if _, err := fecha(v); err != nil {
			t.Errorf("%v: %v", v, err)
		}
	}
}

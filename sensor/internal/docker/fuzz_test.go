// SPDX-License-Identifier: AGPL-3.0-only

package docker

import (
	"bytes"
	"strings"
	"testing"
)

// FuzzEventosOOM: el flujo de eventos del motor se lee por líneas. Nunca un pánico, y cada evento
// entregado lleva el nombre de la trampa.
//
//	go test ./internal/docker -run xxx -fuzz FuzzEventosOOM -fuzztime 60s
func FuzzEventosOOM(f *testing.F) {
	f.Add([]byte(`{"Type":"container","Action":"oom","Actor":{"ID":"abc","Attributes":{"sugardaddy.trampa":"t1"}},"time":1700000000}` + "\n"))
	f.Add([]byte(`{"status":"oom","Actor":{"Attributes":{"sugardaddy.trampa":"t"}},"timeNano":9223372036854775807}` + "\n\n  \n"))
	f.Add([]byte(`{"Actor":{"Attributes":null}}` + "\n" + `[` + "\n"))
	f.Fuzz(func(t *testing.T, flujo []byte) {
		_ = leerEventosOOM(bytes.NewReader(flujo), func() bool { return false }, func(e EventoOOM) {
			if e.Trampa == "" {
				t.Fatalf("evento sin trampa: %+v", e)
			}
		})
	})
}

// FuzzPrimerFicheroTar: el tar que devuelve el motor con un fichero de un contenedor (que puede
// estar tomado). Nunca un pánico ni más del tope.
//
//	go test ./internal/docker -run xxx -fuzz FuzzPrimerFicheroTar -fuzztime 60s
func FuzzPrimerFicheroTar(f *testing.F) {
	f.Add([]byte(strings.Repeat("\x00", 1024)), int64(16))
	f.Add(append([]byte("a"+strings.Repeat("\x00", 99)+"0000644\x000000000\x000000000\x0000000000004\x0000000000000\x00 0"), make([]byte, 600)...), int64(2))
	f.Fuzz(func(t *testing.T, datos []byte, tope int64) {
		if tope < 0 || tope > 1<<20 {
			return
		}
		b, err := primerFicheroTar(bytes.NewReader(datos), tope)
		if err == nil && int64(len(b)) > tope {
			t.Fatalf("%d bytes con un tope de %d", len(b), tope)
		}
	})
}

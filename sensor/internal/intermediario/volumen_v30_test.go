// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
)

// V30 (auditoría 2026-11-27): al arrancar una trampa, sd-motor mira las opciones guardadas de
// cada volumen con nombre, que son las que usa Docker, y no solo el DriverConfig del
// contenedor: un volumen ya creado con una carpeta cualquiera no se monta.
func TestVolumenGuardadoFueraDelDisco(t *testing.T) {
	dir, err := os.MkdirTemp("", "sdv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	opciones := ""
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/t/json":
			_, _ = io.WriteString(w, `{"Config":{"Labels":{"sugardaddy.trampa":"cache-1","sugardaddy.sensor":"local"}},`+
				`"HostConfig":{"Mounts":[{"Type":"volume","Source":"sd-local-cache-1-0","Target":"/datos"}]}}`)
		case "/volumes/sd-local-cache-1-0":
			_, _ = io.WriteString(w, `{"Name":"sd-local-cache-1-0","Driver":"local","Options":`+opciones+`}`)
		default:
			w.WriteHeader(404)
		}
	})
	ln, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = http.Serve(ln, h) }()
	s := &Servidor{Docker: filepath.Join(dir, "d.sock"), Reglas: reglasPrueba()}
	s.preparar()
	ctx := context.Background()
	for _, c := range []struct {
		op   string
		vale bool
	}{
		{`null`, true},
		{`{}`, true},
		{`{"type":"none","o":"bind","device":"` + filepath.Join(discos.Dir(datosPrueba, "cache-1"), "escribible-0") + `"}`, true},
		{`{"type":"none","o":"bind","device":"/etc"}`, false},
		{`{"type":"none","o":"bind","device":"` + filepath.Join(discos.Dir(datosPrueba, "otra"), "escribible-0") + `"}`, false},
		{`{"type":"nfs","o":"addr=10.0.0.1","device":":/x"}`, false},
	} {
		opciones = c.op
		if err := s.revalidarMontajes(ctx, "t"); (err == nil) != c.vale {
			t.Errorf("%s: %v", c.op, err)
		}
	}
}

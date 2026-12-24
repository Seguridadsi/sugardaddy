// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker/motorfalso"
)

// motorDeServicios: un Docker falso con el contenedor de sd-motor (si hay) y lo
// justo para cambiarle la imagen. sano: lo que dice el healthcheck del nuevo.
func motorDeServicios(t *testing.T, conMotor bool, sano string) (*docker.Cliente, *[]string) {
	t.Helper()
	base, err := os.MkdirTemp("", "sd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	sock := filepath.Join(base, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var llamadas []string
	srv := &http.Server{Handler: motorfalso.Envolver(motorfalso.Docker24, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		llamadas = append(llamadas, r.Method+" "+r.URL.Path)
		mu.Unlock()
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/version"):
			_, _ = w.Write([]byte(`{"ApiVersion":"1.43"}`))
		case strings.HasSuffix(p, "/containers/json"):
			if conMotor && strings.Contains(r.URL.Query().Get("filters"), "sd-motor") {
				_, _ = w.Write([]byte(`[{"Id":"viejo","Names":["/sugardaddy-sd-motor-1"],"State":"running"}]`))
				return
			}
			_, _ = w.Write([]byte(`[]`))
		case strings.HasSuffix(p, "/containers/viejo/json"):
			_, _ = w.Write([]byte(`{"Name":"/sugardaddy-sd-motor-1","Image":"sha256:viejo","Config":{"Image":"r/sensor@sha256:viejo",
				"Labels":{"sugardaddy.servicio":"sd-motor"},"Healthcheck":{"Test":["CMD","/app","salud-motor","/run/sd-motor/motor.sock"]}},
				"HostConfig":{"NetworkMode":"none"},"NetworkSettings":{"Networks":{}}}`))
		case strings.HasSuffix(p, "/containers/nuevo/json"):
			_, _ = w.Write([]byte(`{"State":{"Running":true,"Health":{"Status":"` + sano + `"}}}`))
		case strings.HasSuffix(p, "/containers/create"):
			_, _ = w.Write([]byte(`{"Id":"nuevo"}`))
		case strings.Contains(p, "/images/"):
			_, _ = w.Write([]byte(`{"Config":{}}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return docker.Nuevo(sock), &llamadas
}

func TestAplicarSaltaUnServicioQueElNodoNoTiene(t *testing.T) {
	d, llamadas := motorDeServicios(t, false, "healthy")
	a := &Aplicador{Docker: d, EsperaSalud: time.Second, Log: func(string, ...any) {}}
	if err := a.Aplicar(context.Background(), Release{Servicios: map[string]string{"sd-motor": "r/sensor@sha256:nuevo"}}); err != nil {
		t.Fatalf("un nodo sin sd-motor no debe fallar ni deshacer: %v", err)
	}
	for _, l := range *llamadas {
		if strings.Contains(l, "/create") || strings.Contains(l, "/rename") {
			t.Fatalf("no debía tocar nada: %v", *llamadas)
		}
	}
}

func TestAplicarCambiaSdMotorConSuHealthcheck(t *testing.T) {
	d, llamadas := motorDeServicios(t, true, "healthy")
	a := &Aplicador{Docker: d, EsperaSalud: 5 * time.Second, Log: func(string, ...any) {}}
	if err := a.Aplicar(context.Background(), Release{Servicios: map[string]string{"sd-motor": "r/sensor@sha256:nuevo"}}); err != nil {
		t.Fatalf("sd-motor con healthcheck: %v", err)
	}
	if !strings.Contains(strings.Join(*llamadas, "\n"), "DELETE /containers/viejo") {
		t.Fatalf("el anterior se tenía que retirar: %v", *llamadas)
	}
}

func TestAplicarDeshaceSiElHealthcheckFalla(t *testing.T) {
	d, llamadas := motorDeServicios(t, true, "unhealthy")
	a := &Aplicador{Docker: d, EsperaSalud: 5 * time.Second, Log: func(string, ...any) {}}
	if err := a.Aplicar(context.Background(), Release{Servicios: map[string]string{"sd-motor": "r/sensor@sha256:nuevo"}}); err == nil {
		t.Fatal("un sd-motor enfermo tenía que fallar")
	}
	if !strings.Contains(strings.Join(*llamadas, "\n"), "POST /containers/viejo/start") {
		t.Fatalf("el anterior tenía que volver a marcha: %v", *llamadas)
	}
}

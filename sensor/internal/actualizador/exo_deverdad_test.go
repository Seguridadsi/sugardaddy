// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// TestExoDeVerdad no corre en «go test ./...»: lo lanza herramientas/probar-exo.sh con
// SD_EXO_SOCKET (el socket de Docker) y SD_EXO_IMAGEN (la imagen de sugardaddy-exo).
// Con una consola de mentira, comprueba que el actualizador arranca el contenedor
// cuando hace falta, en la red interna y la suya, y lo quita cuando deja de hacer falta.
func TestExoDeVerdad(t *testing.T) {
	socket, imagen := os.Getenv("SD_EXO_SOCKET"), os.Getenv("SD_EXO_IMAGEN")
	if socket == "" || imagen == "" {
		t.Skip("solo con herramientas/probar-exo.sh")
	}
	proyecto := os.Getenv("SD_EXO_PROYECTO")
	var necesario atomic.Bool
	necesario.Store(true)
	consola := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/actualizador/exo" || r.Header.Get("Authorization") != "Bearer t" {
			http.Error(w, "no", http.StatusNotFound)
			return
		}
		if necesario.Load() {
			_, _ = w.Write([]byte(`{"necesario":true}`))
		} else {
			_, _ = w.Write([]byte(`{"necesario":false}`))
		}
	}))
	defer consola.Close()
	local := t.TempDir()
	if err := os.WriteFile(filepath.Join(local, "versiones.env"), []byte("EXO_IMAGEN="+imagen+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := docker.Nuevo(socket)
	e := &Exo{Docker: d, Consola: consola.URL, Token: "t", HTTP: consola.Client(), Local: local, Proyecto: proyecto,
		Log: func(m string, a ...any) { t.Log(append([]any{m}, a...)...) }}
	ctx, cancelar := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancelar()

	if err := e.Vuelta(ctx); err != nil {
		t.Fatalf("arrancar: %v", err)
	}
	c, err := e.actual(ctx)
	if err != nil || c == nil || c.State != "running" {
		t.Fatalf("no está en marcha: %+v %v", c, err)
	}
	for _, red := range []string{proyecto + "_interna", proyecto + "_exo"} {
		if _, ok := c.NetworkSettings.Networks[red]; !ok {
			t.Fatalf("no está en %s: %v", red, c.NetworkSettings.Networks)
		}
	}
	// Una segunda vuelta no lo rehace.
	id := c.ID
	if err := e.Vuelta(ctx); err != nil {
		t.Fatal(err)
	}
	if c2, _ := e.actual(ctx); c2 == nil || c2.ID != id {
		t.Fatal("una vuelta sin cambios lo ha rehecho")
	}
	if os.Getenv("SD_EXO_DEJAR") != "" {
		return // probar-exo.sh le habla y luego lo quita con otra vuelta
	}
	necesario.Store(false)
	if err := e.Vuelta(ctx); err != nil {
		t.Fatalf("quitar: %v", err)
	}
	if c, _ := e.actual(ctx); c != nil {
		t.Fatal("sigue ahí sin hacer falta")
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Los eventos de memoria: el filtro lo pone sd-motor y no se puede cambiar desde fuera.
func TestEventosFiltroForzado(t *testing.T) {
	c, falso := arrancar(t)
	// Quien pide intenta ver todos los eventos (de todos los contenedores) y otro tipo.
	filtros := url.QueryEscape(`{"type":["container","network"],"event":["exec_create","die"],"label":["otra=cosa"]}`)
	if cod, cuerpo := pedir(t, c, "GET", "/v1.47/events?filters="+filtros+"&since=1700000000&otro=1", "", nil); cod != 200 {
		t.Fatalf("events: %d %s", cod, cuerpo)
	}
	if cod, cuerpo := pedir(t, c, "GET", "/events", "", nil); cod != 200 {
		t.Fatalf("events sin versión ni filtros: %d %s", cod, cuerpo)
	}
	falso.mu.Lock()
	recibidas := append([]string(nil), falso.consultaEventos...)
	falso.mu.Unlock()
	if len(recibidas) != 2 {
		t.Fatalf("llegaron %d consultas a Docker: %v", len(recibidas), recibidas)
	}
	for _, raw := range recibidas {
		q, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatal(err)
		}
		var f map[string][]string
		if err := json.Unmarshal([]byte(q.Get("filters")), &f); err != nil {
			t.Fatalf("filters no es JSON: %s", raw)
		}
		if len(f) != 3 || strings.Join(f["type"], ",") != "container" || strings.Join(f["event"], ",") != "oom" ||
			strings.Join(f["label"], ",") != EtiquetaTrampa {
			t.Fatalf("el filtro no es el forzado: %v", f)
		}
		if q.Has("until") || q.Has("otro") {
			t.Fatalf("llegó un parámetro ajeno: %s", raw)
		}
	}
	if q, _ := url.ParseQuery(recibidas[0]); q.Get("since") != "1700000000" {
		t.Fatalf("since se pierde: %s", recibidas[0])
	}
}

func TestEventosRechazos(t *testing.T) {
	c, falso := arrancar(t)
	futuro := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	for nombre, ruta := range map[string]string{
		"until":           "/v1.47/events?until=1700000000",
		"since futuro":    "/v1.47/events?since=" + futuro,
		"since texto":     "/v1.47/events?since=2024-01-01T00:00:00Z",
		"since duración":  "/v1.47/events?since=10m",
		"since con signo": "/v1.47/events?since=-5",
		"since enorme":    "/v1.47/events?since=99999999999999",
	} {
		if cod, _ := pedir(t, c, "GET", ruta, "", nil); cod != 403 {
			t.Errorf("%s: %d (quería 403)", nombre, cod)
		}
	}
	// Otro método, nunca.
	if cod, _ := pedir(t, c, "POST", "/v1.47/events", "", nil); cod != 403 {
		t.Errorf("POST /events: %d", cod)
	}
	falso.mu.Lock()
	defer falso.mu.Unlock()
	if len(falso.consultaEventos) != 0 {
		t.Fatalf("una petición rechazada llegó a Docker: %v", falso.consultaEventos)
	}
}

func TestEventosTopeDeFlujos(t *testing.T) {
	s := &Servidor{}
	s.flujos.Store(TopeFlujosAbiertos)
	// Con el tope alcanzado se rechaza sin tocar Docker (el proxy ni se prepara).
	r := httptest.NewRequest("GET", "/events", nil)
	err := s.eventos(httptest.NewRecorder(), r)
	var rz *Rechazo
	if !errors.As(err, &rz) {
		t.Fatalf("quería un rechazo y salió %v", err)
	}
	if n := s.flujos.Load(); n != TopeFlujosAbiertos {
		t.Fatalf("el rechazo dejó el contador en %d", n)
	}
}

// Ninguna forma de escribir la consulta o la ruta deja pasar un parámetro de Docker a /events:
// «until» codificado se rechaza; lo demás (punto y coma, duplicados, mayúsculas) no llega a Docker.
func TestEventosCodificacionNoSaltaElFiltro(t *testing.T) {
	c, falso := arrancar(t)
	for nombre, ruta := range map[string]string{
		"until codificado":       "/v1.47/events?%75ntil=1700000000",
		"until doble codificado": "/v1.47/events?until=1&%75ntil=2",
		"ruta con barra final":   "/v1.47/events/",
		"ruta con doble barra":   "//v1.47/events",
		"ruta con punto":         "/v1.47/./events",
		"ruta codificada":        "/v1.47/%65vents/x",
	} {
		if cod, _ := pedir(t, c, "GET", ruta, "", nil); cod != 403 && cod != 404 && cod != 301 {
			t.Errorf("%s: %d", nombre, cod)
		}
	}
	// Lo que Go descarta al leer la consulta (punto y coma) y los duplicados: llega solo el filtro y since.
	for _, ruta := range []string{
		"/v1.47/events?since=1700000000;until=5",
		"/v1.47/events?since=1700000000&since=1&Until=5&UNTIL=5&filters=%7B%7D&filters=%7B%7D",
	} {
		if cod, cuerpo := pedir(t, c, "GET", ruta, "", nil); cod != 200 {
			t.Fatalf("%s: %d %s", ruta, cod, cuerpo)
		}
	}
	falso.mu.Lock()
	defer falso.mu.Unlock()
	for _, raw := range falso.consultaEventos {
		q, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatal(err)
		}
		for k := range q {
			if k != "filters" && k != "since" {
				t.Errorf("llegó el parámetro %q a Docker: %s", k, raw)
			}
		}
		if strings.Contains(q.Get("filters"), "{}") || !strings.Contains(q.Get("filters"), `"oom"`) {
			t.Errorf("filtro no forzado: %s", raw)
		}
	}
	if len(falso.consultaEventos) != 2 {
		t.Fatalf("consultas que llegaron a Docker: %v", falso.consultaEventos)
	}
}

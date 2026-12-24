// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/simulacion"
)

// simuladorPrueba: lo que manda simulacion.Gestor (sin la cabecera, que mira Reglas.Simulador).
func simuladorPrueba() map[string]any {
	var m map[string]any
	_ = json.Unmarshal([]byte(strings.ReplaceAll(`{
		"Image": "r/sd-simulador@sha256:cccc",
		"Env": ["SD_FORMA=login-ssh"],
		"Labels": {"sugardaddy.simulador": "local", "sugardaddy.ejercicio": "e1"},
		"HostConfig": {
			"NetworkMode": "sugardaddy-simulador",
			"ReadonlyRootfs": true,
			"CapDrop": ["ALL"],
			"SecurityOpt": ["no-new-privileges"],
			"Memory": 67108864, "MemorySwap": 67108864, "NanoCpus": 250000000, "PidsLimit": 32,
			"RestartPolicy": {"Name": "no"},
			"LogConfig": {"Type": "json-file", "Config": {"max-size": "10m"}},
			"Mounts": [{"Type": "bind", "Source": "/opt/sd/datos/sensor/licencia.json", "Target": "/sugardaddy/licencia.json", "ReadOnly": true}]
		}
	}`, "/opt/sd/datos/sensor", datosPrueba)), &m)
	return m
}

func TestSimulador(t *testing.T) {
	r := reglasPrueba()
	p := Peticion{Nombre: "sd_simulador_local_e1", Config: simuladorPrueba(), Simulacion: "carga"}
	// Sin la regla del simulador (Community, o sd-motor sin ella): nunca.
	if _, err := r.Validar(p); err == nil || !strings.Contains(err.Error(), "adversary simulation") {
		t.Fatalf("sin regla: %v", err)
	}
	var vista string
	r.Simulador = func(_ map[string]any, carga string) error {
		vista = carga
		if carga != "carga" {
			return errors.New("there is no signed activation order")
		}
		return nil
	}
	if tipo, err := r.Validar(p); err != nil || tipo != TipoSimulador || vista != "carga" {
		t.Fatalf("el simulador bueno: %v %v %q", tipo, err, vista)
	}
	p.Simulacion = ""
	if _, err := r.Validar(p); err == nil || !strings.Contains(err.Error(), "signed activation order") {
		t.Errorf("la regla decide: %v", err)
	}
	p.Simulacion = "carga"

	malos := map[string]func(cfg map[string]any){
		"con privilegios":                 func(c map[string]any) { hc(c)["Privileged"] = true },
		"sin quitar capacidades":          func(c map[string]any) { delete(hc(c), "CapDrop") },
		"montando otra cosa":              func(c map[string]any) { montaje(c, 0)["Source"] = datosPrueba + "/registros/x" },
		"la licencia escribible":          func(c map[string]any) { montaje(c, 0)["ReadOnly"] = false },
		"la licencia en otro sitio":       func(c map[string]any) { montaje(c, 0)["Target"] = "/etc/passwd" },
		"dos montajes":                    func(c map[string]any) { hc(c)["Mounts"] = append(hc(c)["Mounts"].([]any), hc(c)["Mounts"].([]any)[0]) },
		"con el socket de Docker":         func(c map[string]any) { montaje(c, 0)["Source"] = "/var/run/docker.sock" },
		"también trampa":                  func(c map[string]any) { c["Labels"].(map[string]any)["sugardaddy.trampa"] = "x" },
		"con campos que sd-motor no sabe": func(c map[string]any) { hc(c)["Devices"] = []any{} },
	}
	for nombre, f := range malos {
		c := simuladorPrueba()
		f(c)
		if _, err := r.Validar(Peticion{Nombre: p.Nombre, Config: c, Simulacion: "carga"}); err == nil {
			t.Errorf("%s: lo deja pasar", nombre)
		}
	}
	if !EtiquetasNuestras(map[string]string{EtiquetaSimulador: "local"}) {
		t.Error("el sensor no podría parar ni borrar su simulador")
	}
}

func TestRedSimulador(t *testing.T) {
	buena := func() map[string]any {
		return map[string]any{"Name": RedSimulador, "Driver": "bridge", "Labels": map[string]any{"sugardaddy": "red"},
			"Options": map[string]any{"com.docker.network.bridge.enable_icc": "false",
				"com.docker.network.bridge.enable_ip_masquerade": "false", "com.docker.network.bridge.name": PuenteSimulador}}
	}
	if err := ValidarRed(buena(), nil); err != nil {
		t.Fatalf("la red del simulador: %v", err)
	}
	malas := map[string]func(r map[string]any){
		"con salida a internet": func(r map[string]any) {
			r["Options"].(map[string]any)["com.docker.network.bridge.enable_ip_masquerade"] = "true"
		},
		"con icc": func(r map[string]any) { r["Options"].(map[string]any)["com.docker.network.bridge.enable_icc"] = "true" },
		"con el puente de trampas": func(r map[string]any) {
			r["Options"].(map[string]any)["com.docker.network.bridge.name"] = "sd-trampas0"
		},
		"macvlan": func(r map[string]any) { r["Driver"] = "macvlan" },
		"con subred elegida": func(r map[string]any) {
			r["IPAM"] = map[string]any{"Config": []any{map[string]any{"Subnet": "10.0.0.0/24"}}}
		},
		"unible": func(r map[string]any) { r["Attachable"] = true },
	}
	for nombre, f := range malas {
		r := buena()
		f(r)
		if err := ValidarRed(r, nil); err == nil {
			t.Errorf("%s: la deja crear", nombre)
		}
	}
}

// Arrancar el simulador pone antes su tabla con los puertos de SD_DESTINOS; si no se puede, no
// arranca. Borrarlo la quita.
func TestRedDelSimuladorAlArrancarYBorrar(t *testing.T) {
	if !simulacion.Disponible {
		t.Skip("Community: el simulador nunca arranca")
	}
	var arrancadas, borradas atomic.Int32
	docker := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/containers/sim/json") && borradas.Load() == 0:
			_, _ = io.WriteString(w, `{"Config":{"Labels":{"sugardaddy.simulador":"local","sugardaddy.ejercicio":"e1"},
				"Env":["SD_FORMA=login-ssh","SD_DESTINOS=2222,8080"]},"HostConfig":{}}`)
		case strings.HasSuffix(r.URL.Path, "/start"):
			arrancadas.Add(1)
			w.WriteHeader(204)
		case r.Method == http.MethodDelete:
			borradas.Add(1)
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
	dir, err := os.MkdirTemp("", "sds") // corta: el socket no cabe en t.TempDir() en macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = http.Serve(ln, docker) }()
	s := &Servidor{Docker: filepath.Join(dir, "d.sock"), Reglas: Reglas{Datos: datosPrueba}}
	pedir := func(metodo, ruta string) int {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(metodo, ruta, nil))
		return rec.Code
	}
	if c := pedir(http.MethodPost, "/v1.43/containers/sim/start"); c != http.StatusForbidden || arrancadas.Load() != 0 {
		t.Fatalf("sin cómo limitar su red no arranca: %d", c)
	}
	var vistos [][]int
	fallo := errors.New("nft: no nf_tables")
	s.RedSimulador = func(_ context.Context, p []int, _ []netip.Prefix, _ []netip.Addr) error {
		vistos = append(vistos, p)
		return fallo
	}
	if c := pedir(http.MethodPost, "/v1.43/containers/sim/start"); c != http.StatusForbidden || arrancadas.Load() != 0 {
		t.Fatalf("si la tabla no se pone, no arranca: %d", c)
	}
	fallo = nil
	if c := pedir(http.MethodPost, "/v1.43/containers/sim/start"); c != 204 || arrancadas.Load() != 1 {
		t.Fatalf("con la tabla puesta arranca: %d", c)
	}
	if c := pedir(http.MethodDelete, "/v1.43/containers/sim?force=1"); c != 204 || borradas.Load() != 1 {
		t.Fatalf("se borra: %d", c)
	}
	if len(vistos) != 3 || fmt.Sprint(vistos[1]) != "[2222 8080]" || vistos[2] != nil {
		t.Fatalf("puesta con sus puertos y quitada al borrar: %v", vistos)
	}
}

// Fase 4: con SD_ALCANCE, la tabla se limita a los puertos de los destinos «IPv4:puerto» y a
// los rangos aprobados, no a los puertos pelados de la fase 3.
func TestRedDelSimuladorFase4(t *testing.T) {
	if !simulacion.Disponible {
		t.Skip("Community: el simulador nunca arranca")
	}
	docker := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/containers/sim/json"):
			_, _ = io.WriteString(w, `{"Config":{"Labels":{"sugardaddy.simulador":"local","sugardaddy.ejercicio":"e1"},
				"Env":["SD_FORMA=rociar-ldap","SD_DESTINOS=10.0.0.10:389,10.0.0.11:389",
				"SD_ALCANCE={\"rangos\":[\"10.0.0.0/24\"],\"puertos\":[389,636]}"]},"HostConfig":{}}`)
		case strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	})
	dir, err := os.MkdirTemp("", "sds")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = http.Serve(ln, docker) }()
	s := &Servidor{Docker: filepath.Join(dir, "d.sock"), Reglas: Reglas{Datos: datosPrueba}}
	var puertos []int
	var alcance []netip.Prefix
	s.RedSimulador = func(_ context.Context, p []int, a []netip.Prefix, _ []netip.Addr) error {
		puertos, alcance = p, a
		return nil
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1.43/containers/sim/start", nil))
	if rec.Code != 204 {
		t.Fatalf("arranca: %d", rec.Code)
	}
	if fmt.Sprint(puertos) != "[389]" || len(alcance) != 1 || alcance[0] != netip.MustParsePrefix("10.0.0.0/24") {
		t.Fatalf("puertos de los destinos y rangos del alcance: %v %v", puertos, alcance)
	}
}

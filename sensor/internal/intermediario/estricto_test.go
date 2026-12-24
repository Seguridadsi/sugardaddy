// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// ZS-1: una clave que solo cambia en mayúsculas no puede colarse en ningún
// objeto anidado, ni sola ni junto a la buena (auditoría 2026-11-26).
func TestClavesConOtrasMayusculas(t *testing.T) {
	casos := map[string]func(c map[string]any){
		"RestartPolicy name sola": func(c map[string]any) {
			hc(c)["RestartPolicy"] = map[string]any{"name": "always"}
		},
		"RestartPolicy duplicada": func(c map[string]any) {
			hc(c)["RestartPolicy"] = map[string]any{"Name": "no", "name": "always"}
		},
		"LogConfig type duplicada": func(c map[string]any) {
			hc(c)["LogConfig"] = map[string]any{"Type": "json-file", "type": "syslog"}
		},
		"LogConfig config ajena": func(c map[string]any) {
			hc(c)["LogConfig"] = map[string]any{"Type": "json-file", "config": map[string]any{"syslog-address": "udp://x"}}
		},
		"LogConfig opción ajena": func(c map[string]any) {
			hc(c)["LogConfig"] = map[string]any{"Type": "json-file", "Config": map[string]any{"syslog-address": "udp://x"}}
		},
		"PortBindings hostport": func(c map[string]any) {
			hc(c)["PortBindings"] = map[string]any{"6379/tcp": []any{map[string]any{"HostPort": "6379", "hostIp": "10.0.0.1"}}}
		},
		"DriverConfig options": func(c map[string]any) {
			m := hc(c)["Mounts"].([]any)
			m[3].(map[string]any)["VolumeOptions"] = map[string]any{"DriverConfig": map[string]any{
				"Name": "local", "options": map[string]any{"type": "none", "o": "bind", "device": "/run"}}}
		},
	}
	for nombre, cambiar := range casos {
		cfg := configPrueba()
		cambiar(cfg)
		// Por el mismo camino que una petición real: JSON → mapa.
		b, _ := json.Marshal(cfg)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		errA := sinClavesAmbiguas(m, "")
		_, errV := reglasPrueba().Validar(Peticion{Config: m, Manifiesto: manifiestoPrueba()})
		if errA == nil && errV == nil {
			t.Errorf("%s: pasó", nombre)
		}
	}
	// La configuración normal sigue pasando.
	if err := sinClavesAmbiguas(configPrueba(), ""); err != nil {
		t.Fatal(err)
	}
}

// ZS-2: ni versiones de la API por debajo de la del sensor, ni cuerpo en start.
func TestStartSinCuerpoYVersionMinima(t *testing.T) {
	c, falso := arrancar(t)
	for _, x := range []struct {
		metodo, ruta, cuerpo string
		quiero               int
	}{
		{"POST", "/v1.23/containers/sd-local-cache-1/start", "", 403},
		{"POST", "/v1.40/containers/sd-local-cache-1/start", "", 403},
		{"POST", "/v1.41/containers/sd-local-cache-1/start", "", 204},
		{"POST", "/containers/sd-local-cache-1/start", "", 204},
		{"POST", "/v1.47/containers/sd-local-cache-1/start", `{"Privileged":true,"Binds":["/:/h"]}`, 403},
		{"POST", "/v1.47/containers/sd-local-cache-1/stop", `{}`, 403},
		{"GET", "/v1.12/version", "", 403},
	} {
		if cod, cuerpo := pedir(t, c, x.metodo, x.ruta, x.cuerpo, nil); cod != x.quiero {
			t.Errorf("%s %s %q: %d (quería %d) %s", x.metodo, x.ruta, x.cuerpo, cod, x.quiero, cuerpo)
		}
	}
	for _, r := range falso.recibidas {
		if strings.Contains(r, "/v1.23/") || strings.Contains(r, "/v1.12/") {
			t.Fatalf("una versión vieja llegó a Docker: %s", r)
		}
	}
	// Un create con claves ambiguas tampoco llega a Docker.
	cfg := configPrueba()
	b, _ := json.Marshal(cfg)
	ambiguo := strings.Replace(string(b), `"RestartPolicy":{"Name":"unless-stopped"}`, `"RestartPolicy":{"Name":"unless-stopped","name":"always"}`, 1)
	if ambiguo == string(b) {
		t.Fatal("la prueba no cambió el cuerpo")
	}
	man, _ := json.Marshal(manifiestoPrueba())
	cab := map[string]string{CabeceraManifiesto: base64.StdEncoding.EncodeToString(man)}
	if cod, cuerpo := pedir(t, c, "POST", "/v1.47/containers/create?name=sd-local-cache-1", ambiguo, cab); cod != 403 {
		t.Fatalf("create ambiguo: %d %s", cod, cuerpo)
	}
}

// ZS-4: ni el grupo 0 ni el de Docker de la máquina, por nombre o por número.
func TestGrupoDeLaTrampa(t *testing.T) {
	r := reglasPrueba()
	r.GruposVetados = []string{"998"}
	for _, u := range []string{"65534:0", "65534:00", "65534:0998", "65534:root", "65534:docker", "65534:998", "65534:disk", "65534:6", "65534:+0", "00:00", "0x0:1"} {
		cfg := configPrueba()
		cfg["User"] = u
		if _, err := r.Validar(Peticion{Config: cfg, Manifiesto: manifiestoPrueba()}); err == nil {
			t.Errorf("User %q pasó", u)
		}
	}
	// El grupo del sensor (el del socket de sd-motor) tampoco: lo añade gruposDeLaMaquina.
	r.GruposVetados = gruposDeLaMaquina(filepath.Join(t.TempDir(), "no-hay.sock"), UIDSensor)
	for _, u := range []string{"65534:65532", "65532:65532", "1000:65532"} {
		cfg := configPrueba()
		cfg["User"] = u
		if _, err := r.Validar(Peticion{Config: cfg, Manifiesto: manifiestoPrueba()}); err == nil {
			t.Errorf("User %q pasó con el grupo del sensor", u)
		}
	}
	r.GruposVetados = []string{"998"}
	for _, u := range []string{"65534:65534", "65534"} {
		cfg := configPrueba()
		cfg["User"] = u
		if _, err := r.Validar(Peticion{Config: cfg, Manifiesto: manifiestoPrueba()}); err != nil {
			t.Errorf("User %q: %v", u, err)
		}
	}
	// Y el de la imagen.
	r.UsuarioImagen = func(string) (string, error) { return "65534:998", nil }
	if _, err := r.Validar(Peticion{Config: configPrueba(), Manifiesto: manifiestoPrueba()}); err == nil {
		t.Error("una imagen con el grupo de Docker pasó")
	}
}

// Docker casa las claves con el plegado de mayúsculas de Unicode (bytes.EqualFold), que
// junta «s» con «ſ» (U+017F) y «k» con «K» (U+212A); strings.ToLower no junta la «ſ». Con
// «Binds» y «Bindſ» en el mismo objeto, sd-motor revisaba una y Docker aplicaba la última
// (revisión del 2026-12-05).
func TestClavesQueDockerPlegaConOtroAlfabeto(t *testing.T) {
	for _, par := range [][2]string{
		{"Binds", "Bindſ"},
		{"Options", "Optionſ"},
		{"Links", "LinKs"},
		{"Name", "name"},
	} {
		texto := `{"HostConfig":{"` + par[0] + `":[],"` + par[1] + `":["/:/host"]}}`
		var m map[string]any
		if err := json.Unmarshal([]byte(texto), &m); err != nil {
			t.Fatal(err)
		}
		if err := sinClavesAmbiguas(m, ""); err == nil {
			t.Errorf("%q y %q pasaron como claves distintas", par[0], par[1])
		}
	}
	// Dos claves de verdad distintas siguen valiendo.
	var m map[string]any
	_ = json.Unmarshal([]byte(`{"Binds":[],"Bindings":[],"s":1,"S2":2}`), &m)
	if err := sinClavesAmbiguas(m, ""); err != nil {
		t.Fatal(err)
	}
}

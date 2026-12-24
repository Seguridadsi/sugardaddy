// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

func contenedorExo(imagen, estado string, redes ...string) *docker.Contenedor {
	c := &docker.Contenedor{ID: "x", State: estado, Labels: map[string]string{EtiquetaExoImagen: imagen}}
	c.NetworkSettings.Networks = map[string]docker.PuntoDeRed{}
	for _, r := range redes {
		c.NetworkSettings.Networks[r] = docker.PuntoDeRed{}
	}
	return c
}

func TestDecidirExo(t *testing.T) {
	const img, red = "acr/sugardaddy-exo@sha256:aa", "sugardaddy_interna"
	casos := []struct {
		nombre    string
		necesario bool
		imagen    string
		actual    *docker.Contenedor
		quiero    int
	}{
		{"no hace falta y no está", false, img, nil, ExoNada},
		{"no hace falta y está", false, img, contenedorExo(img, "running", red), ExoQuitar},
		{"hace falta y no está", true, img, nil, ExoCrear},
		{"hace falta, versión sin imagen", true, "", nil, ExoSinImagen},
		{"versión sin imagen, se quita el viejo", true, "", contenedorExo(img, "running", red), ExoQuitar},
		{"ya está bien", true, img, contenedorExo(img, "running", red, "sugardaddy_exo"), ExoNada},
		{"otra imagen", true, img, contenedorExo("vieja", "running", red), ExoCrear},
		{"parado", true, img, contenedorExo(img, "exited", red), ExoCrear},
		{"sin la red interna", true, img, contenedorExo(img, "running", "sugardaddy_exo"), ExoCrear},
	}
	for _, c := range casos {
		if got := DecidirExo(c.necesario, c.imagen, c.actual, red); got != c.quiero {
			t.Errorf("%s: %d, quería %d", c.nombre, got, c.quiero)
		}
	}
}

func TestConfigExo(t *testing.T) {
	cfg := ConfigExo("img", "sugardaddy_exo", map[string]string{"PROXY_SALIDA": "http://proxy:3128", "PROXY_EXCEPCIONES": "consola"}, true, "/opt/sugardaddy")
	h := cfg["HostConfig"].(map[string]any)
	if h["NetworkMode"] != "sugardaddy_exo" || h["ReadonlyRootfs"] != true {
		t.Fatalf("red o raíz: %v", h)
	}
	if caps := h["CapDrop"].([]string); len(caps) != 1 || caps[0] != "ALL" {
		t.Fatalf("capacidades: %v", caps)
	}
	if _, ok := h["Privileged"]; ok {
		t.Fatal("nunca privilegiado")
	}
	env := cfg["Env"].([]string)
	tiene := func(v string) bool {
		for _, e := range env {
			if e == v {
				return true
			}
		}
		return false
	}
	for _, v := range []string{"HTTPS_PROXY=http://proxy:3128", "NO_PROXY=consola", "NODE_EXTRA_CA_CERTS=/proxy/ca.crt"} {
		if !tiene(v) {
			t.Errorf("falta %s en %v", v, env)
		}
	}
	if m := h["Mounts"].([]map[string]any); m[0]["Source"] != "/opt/sugardaddy/proxy" || m[0]["ReadOnly"] != true {
		t.Errorf("montaje de la CA: %v", m)
	}
	sin := ConfigExo("img", "r", map[string]string{}, false, "")
	if _, ok := sin["HostConfig"].(map[string]any)["Mounts"]; ok {
		t.Error("sin CA no se monta nada")
	}
}

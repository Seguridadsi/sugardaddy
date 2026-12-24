// SPDX-License-Identifier: AGPL-3.0-only

package catalogo

import (
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// Un módulo «prueba» se mide como lo entiende el sensor (plan.Prueba), y solo vale la que
// trae la versión firmada tal cual.
func TestHuellaPrueba(t *testing.T) {
	texto := []byte(`{"id":"sim-ssh-fallido","tipo":"prueba","version":1,"tecnica":"T1110.001","objetivo":"trampa-propia",
		"forma":"login-ssh","parametros":{"intentos":3,"pausaMs":2000},"nombre":"no cuenta"}`)
	p := plan.Prueba{ID: "sim-ssh-fallido", Tipo: "prueba", Version: 1, Tecnica: "T1110.001", Objetivo: "trampa-propia",
		Forma: "login-ssh", Parametros: plan.ParametrosPrueba{Intentos: 3, PausaMs: 2000}}
	h, err := HuellaDeTexto(texto)
	if err != nil || h != HuellaPrueba(p) {
		t.Fatalf("huella %q, %v; quería %q", h, err, HuellaPrueba(p))
	}
	c := &Catalogo{Modulos: map[string][]string{"sim-ssh-fallido": {h}}}
	if !c.PruebaPermitida(p) {
		t.Error("la del catálogo no vale")
	}
	otra := p
	otra.Parametros.Intentos = 5
	if c.PruebaPermitida(otra) {
		t.Error("con otros parámetros vale")
	}
	if (*Catalogo)(nil).PruebaPermitida(p) || (*Catalogo)(nil).Servicio("simulador") != "" {
		t.Error("sin catálogo vale")
	}
}

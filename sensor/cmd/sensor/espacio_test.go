// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/despliegue"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// conDiscos cambia la medida del disco por una tabla: id → parte usada (negativa: sin disco montado).
func conDiscos(t *testing.T, uso map[string]float64) {
	t.Helper()
	viejoUso, viejoMontado := usoDisco, discoMontado
	t.Cleanup(func() { usoDisco, discoMontado = viejoUso, viejoMontado })
	discoMontado = func(dir string) bool { return uso[filepath.Base(dir)] >= 0 }
	usoDisco = func(dir string) (int64, int64, error) {
		p, ok := uso[filepath.Base(dir)]
		if !ok {
			return 0, 0, errors.New("no such disk")
		}
		const total = 1 << 30
		return int64(p * total), total, nil
	}
}

func sensorConDiscos(ids ...string) *sensor {
	var trampas []plan.TrampaPlan
	for _, id := range ids {
		var tp plan.TrampaPlan
		tp.ID = id
		if id != "sin-contenedor" {
			tp.Manifiesto.Contenedor = &plan.Contenedor{}
		}
		trampas = append(trampas, tp)
	}
	s := &sensor{plan: &plan.Plan{Sensor: "s1", Trampas: trampas}}
	s.opc.Datos = "/datos"
	return s
}

func TestElSensorAvisaDelDiscoCasiLlenoDeUnaTrampa(t *testing.T) {
	conDiscos(t, map[string]float64{"llena": 0.95, "bien": 0.5, "sin-disco": -1, "sin-contenedor": 0.99})
	s := sensorConDiscos("llena", "bien", "sin-disco", "sin-contenedor")
	s.vigilarEspacio()
	if len(s.opc.DiscoLleno) != 1 || !strings.Contains(s.opc.DiscoLleno["llena"], "95% full") {
		t.Fatalf("avisos = %v; quiero solo el de «llena» al 95 %%", s.opc.DiscoLleno)
	}
}

func TestElAvisoDelDiscoSeQuitaSoloCuandoBajaDeVerdad(t *testing.T) {
	uso := map[string]float64{"t1": 0.92}
	conDiscos(t, uso)
	s := sensorConDiscos("t1")
	s.vigilarEspacio()
	if s.opc.DiscoLleno["t1"] == "" {
		t.Fatal("al 92 % tiene que avisar")
	}
	// Entre los dos umbrales no parpadea: sigue el aviso.
	uso["t1"] = 0.85
	s.vigilarEspacio()
	if s.opc.DiscoLleno["t1"] == "" {
		t.Fatal("al 85 %, tras haber avisado, el aviso sigue")
	}
	uso["t1"] = 0.70
	s.vigilarEspacio()
	if s.opc.DiscoLleno != nil {
		t.Fatalf("al 70 %% el aviso se va; quedan %v", s.opc.DiscoLleno)
	}
	// Y al 85 % sin aviso previo no avisa.
	uso["t1"] = 0.85
	s.vigilarEspacio()
	if s.opc.DiscoLleno != nil {
		t.Fatalf("al 85 %% sin aviso previo no avisa; hay %v", s.opc.DiscoLleno)
	}
}

func TestElCodigoDelDiscoLlenoEsEstable(t *testing.T) {
	if despliegue.CodigoDiscoLleno != "espacio.disco-lleno" {
		t.Fatalf("la consola casa este código: %q", despliegue.CodigoDiscoLleno)
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker/motorfalso"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
	"github.com/kinomakino/sugardaddy/sensor/internal/salud"
)

// Una trampa que se cae en bucle o a la que el sistema mata por falta de memoria la
// rehace el sensor en el siguiente ciclo, y con el contenedor se van la cuenta de reinicios
// del motor y su OOMKilled: la muestra de salud los decía siempre a 0 y el aviso de la
// consola no llegaba nunca (probado en un banco local, 2026-12-05). Lo que se rehace se
// acumula en la muestra.
func TestLaMuestraDeSaludNoOlvidaLoQueElSensorRehace(t *testing.T) {
	caidas.Lock()
	caidas.m = map[string]*caida{}
	caidas.Unlock()
	o := Opciones{Datos: t.TempDir(), Escucha: "0.0.0.0"}
	s := trampa("t1", "r/gratis@sha256:3200000000000000000000000000000000000000000000000000000000000000")
	no := false
	s.Licencia = &no
	h := huellaDe(t, o, s)
	etiquetas := map[string]string{etiquetaTrampa: "t1", etiquetaSensor: "s1", etiquetaHuella: h}

	// Lo que el motor dice del contenedor que se cayó: 2 reinicios y OOMKilled mientras espera.
	caido := map[string]any{"Id": "c-viejo", "State": "restarting", "Labels": etiquetas}
	m := &motorLicencia{existentes: []map[string]any{caido}}
	servir := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/containers/c-viejo/json" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"RestartCount": 2,
				"State":        map[string]any{"Status": "restarting", "OOMKilled": true},
			})
			return
		}
		m.servir(w, r)
	}
	d := servirMotor(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(servir)))
	p := plan.Plan{Sensor: "s1", Trampas: []plan.TrampaPlan{s}}
	if _, err := Aplicar(context.Background(), d, o, p); err != nil {
		t.Fatal(err)
	}
	if len(m.creados) != 1 || len(m.borrados) == 0 || !strings.Contains(m.borrados[len(m.borrados)-1], "c-viejo") {
		t.Fatalf("el caído se rehace: creados=%d borrados=%v", len(m.creados), m.borrados)
	}

	// El contenedor nuevo llega sin historia (0 reinicios, sin OOM); la muestra suma lo de antes.
	nuevo := map[string]any{"Id": "c-nuevo", "State": "running", "Labels": etiquetas}
	m.mu.Lock()
	m.existentes = []map[string]any{nuevo}
	m.mu.Unlock()
	servir2 := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/containers/c-nuevo/json" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"RestartCount": 0,
				"State":        map[string]any{"Status": "running", "StartedAt": "2026-12-05T21:00:00Z"},
			})
			return
		}
		m.servir(w, r)
	}
	d2 := servirMotor(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(servir2)))
	ts, err := SaludTrampas(context.Background(), d2, "s1")
	if err != nil || len(ts) != 1 {
		t.Fatalf("una trampa en la muestra: %+v %v", ts, err)
	}
	if ts[0].Reinicios != 3 || !ts[0].SinMemoria {
		t.Fatalf("2 reinicios del motor + la caída que la rehízo, y sin memoria: %+v", ts[0])
	}

	// La falta de memoria se olvida pasada la ventana; los reinicios no bajan nunca.
	out := sumarCaidas([]salud.Trampa{{ID: "t1"}}, reloj().Add(ventanaSinMemoria+time.Minute))
	if out[0].SinMemoria || out[0].Reinicios != 3 {
		t.Fatalf("pasada la ventana solo queda la cuenta: %+v", out[0])
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker/motorfalso"
	"github.com/kinomakino/sugardaddy/sensor/internal/salud"
)

// La falta de memoria se ve por los eventos «oom» del motor, no por la bandera de inspect (que
// se borra al reiniciarse la trampa): un oom con su hora dura la ventana de la muestra.
func TestMemoriaPorEventosDelMotor(t *testing.T) {
	caidas.Lock()
	caidas.m = map[string]*caida{}
	caidas.Unlock()
	ahora := time.Now()

	var mu sync.Mutex
	var consultas []url.Values
	abiertos := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" {
			w.WriteHeader(404)
			return
		}
		mu.Lock()
		consultas = append(consultas, r.URL.Query())
		abiertos++
		n := abiertos
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Un oom de una trampa, otro de un contenedor sin etiqueta (no se anota) y un die.
			fmt.Fprintf(w, `{"Type":"container","Action":"oom","Actor":{"ID":"c1","Attributes":{"sugardaddy.trampa":"t-oom"}},"time":%d,"timeNano":%d}`+"\n",
				ahora.Unix(), ahora.UnixNano())
			fmt.Fprintf(w, `{"Type":"container","Action":"oom","Actor":{"ID":"c2","Attributes":{"name":"ajeno"}},"time":%d}`+"\n", ahora.Unix())
			fmt.Fprintf(w, `{"Type":"container","Action":"die","Actor":{"ID":"c1","Attributes":{"sugardaddy.trampa":"t-die"}},"time":%d}`+"\n", ahora.Unix())
		}
		// El flujo se corta (como a los 10 minutos): el sensor reabre.
		if n >= 2 {
			<-r.Context().Done()
		}
	})
	d := servirMotor(t, motorfalso.Envolver(motorfalso.Docker27, h))

	min0, max0 := esperaEventosMin, esperaEventosMax
	t.Cleanup(func() { esperaEventosMin, esperaEventosMax = min0, max0 })
	esperaEventosMin, esperaEventosMax = 20*time.Millisecond, 50*time.Millisecond
	ctx, cancelar := context.WithCancel(context.Background())
	hecho := make(chan struct{})
	go func() { VigilarMemoria(ctx, d); close(hecho) }()

	hasta := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(consultas)
		mu.Unlock()
		if n >= 2 || time.Now().After(hasta) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancelar()
	select {
	case <-hecho:
	case <-time.After(3 * time.Second):
		t.Fatal("VigilarMemoria no acabó al cancelar")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(consultas) < 2 {
		t.Fatalf("el flujo cortado no se reabrió: %d consultas", len(consultas))
	}
	if f := consultas[0].Get("filters"); !strings.Contains(f, `"event":["oom"]`) || !strings.Contains(f, `"label":["sugardaddy.trampa"]`) {
		t.Fatalf("filtro pedido: %s", f)
	}
	if consultas[0].Get("since") == "" || consultas[1].Get("since") == "" {
		t.Fatalf("sin since: %v", consultas)
	}

	ts := sumarCaidas([]salud.Trampa{{ID: "t-oom"}, {ID: "t-die"}, {ID: "ajeno"}}, ahora.Add(time.Minute))
	if !ts[0].SinMemoria {
		t.Fatal("el oom de t-oom no salió en la muestra")
	}
	if ts[1].SinMemoria || ts[2].SinMemoria {
		t.Fatalf("lo que no es un oom de una trampa no cuenta: %+v", ts)
	}
	if h, err := time.Parse(time.RFC3339, ts[0].SinMemoriaDesde); err != nil || h.After(ahora.Add(time.Minute)) || ts[1].SinMemoriaDesde != "" {
		t.Fatalf("la muestra debe llevar la hora del oom (y solo la de quien lo tuvo): %+v", ts)
	}
	// Pasada la ventana, deja de decirse.
	ts = sumarCaidas([]salud.Trampa{{ID: "t-oom"}}, ahora.Add(ventanaSinMemoria+time.Minute))
	if ts[0].SinMemoria || ts[0].SinMemoriaDesde != "" {
		t.Fatal("el oom sigue dándose pasada la ventana")
	}
}

// El mapa de caídas no crece sin fin con nombres que vienen de eventos del motor.
func TestAnotarMemoriaTieneTope(t *testing.T) {
	caidas.Lock()
	caidas.m = map[string]*caida{}
	caidas.Unlock()
	defer func() {
		caidas.Lock()
		caidas.m = map[string]*caida{}
		caidas.Unlock()
	}()
	anotarMemoria(strings.Repeat("x", 129), time.Now())
	for i := 0; i < topeCaidas+50; i++ {
		anotarMemoria(fmt.Sprintf("t-%d", i), time.Now())
	}
	caidas.Lock()
	n, _ := len(caidas.m), caidas.m["t-0"]
	caidas.Unlock()
	if n != topeCaidas {
		t.Fatalf("el mapa tiene %d entradas, tope %d", n, topeCaidas)
	}
}

// OOMKilled de inspect solo vale con el contenedor parado: uno que corre y lo trae puesto perdió
// un proceso hijo y no se ha reiniciado desde entonces, así que la bandera no se borraría nunca y
// la consola avisaría para siempre (visto de punta a punta, 2026-12-06). Eso lo dicen los eventos.
func TestOOMKilledDeInspectSoloValeConElContenedorParado(t *testing.T) {
	estado := map[string]string{"c-corre": "running", "c-parado": "exited", "c-espera": "restarting"}
	d := servirMotor(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for id, st := range estado {
			if r.URL.Path == "/containers/"+id+"/json" {
				fmt.Fprintf(w, `{"RestartCount":0,"State":{"Status":%q,"OOMKilled":true}}`, st)
				return
			}
		}
		w.WriteHeader(404)
	})))
	quiero := map[string]bool{"c-corre": false, "c-parado": true, "c-espera": true}
	for id, st := range estado {
		c := contenedorSalud(context.Background(), d, "t", docker.Contenedor{ID: id, State: st})
		if c.SinMemoria != quiero[id] {
			t.Errorf("%s (%s): SinMemoria=%v, quería %v", id, st, c.SinMemoria, quiero[id])
		}
	}
}

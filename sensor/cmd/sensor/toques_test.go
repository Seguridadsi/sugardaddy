// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/despliegue"
	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

func eventoTocado(trampa, ip string, puerto int) *evento.Evento {
	e := &evento.Evento{}
	e.Trampa.ID = trampa
	e.Origen.IP = ip
	e.Origen.Puerto = puerto
	return e
}

func TestMarcarPorPuertoOPorIPPropia(t *testing.T) {
	ahora := time.Now()
	var ts toques
	a := ts.apuntar(plan.Toque{Trampa: "ftp", Codigo: "abc12345", IPs: []string{"172.20.0.1", "::ffff:10.0.0.11"}}, ahora)
	ts.conPuerto(a, 40000)

	casos := []struct {
		nombre string
		e      *evento.Evento
		marca  bool
	}{
		{"por el puerto, aunque sea otra IP", eventoTocado("ftp", "203.0.113.9", 40000), true},
		{"por la IP del motor, con otro puerto", eventoTocado("ftp", "172.20.0.1", 51000), true},
		{"por la IP de la máquina, escrita en IPv4", eventoTocado("ftp", "10.0.0.11", 51000), true},
		{"otra IP y otro puerto: es de verdad", eventoTocado("ftp", "203.0.113.9", 51000), false},
		{"sin IP ni puerto", eventoTocado("ftp", "", 0), false},
		{"otra trampa", eventoTocado("ssh", "172.20.0.1", 40000), false},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := ts.marcar(c.e, ahora); got != c.marca {
				t.Fatalf("marcar = %v, quería %v", got, c.marca)
			}
			if c.marca && c.e.Detalle[campoToque] != "abc12345" {
				t.Fatalf("sin el código: %v", c.e.Detalle)
			}
			if !c.marca && c.e.Detalle[campoToque] != nil {
				t.Fatalf("marcado de más: %v", c.e.Detalle)
			}
		})
	}
}

func TestMarcarSinPuertoAunNoCasaConPuertoCero(t *testing.T) {
	ahora := time.Now()
	var ts toques
	ts.apuntar(plan.Toque{Trampa: "ftp", Codigo: "abc12345"}, ahora)
	if ts.marcar(eventoTocado("ftp", "203.0.113.9", 0), ahora) {
		t.Fatal("un evento sin puerto no puede casar con un toque que aún no tiene")
	}
}

func TestMarcarCaduca(t *testing.T) {
	ahora := time.Now()
	var ts toques
	ts.apuntar(plan.Toque{Trampa: "ftp", Codigo: "abc12345", IPs: []string{"172.20.0.1"}}, ahora)
	if ts.marcar(eventoTocado("ftp", "172.20.0.1", 1), ahora.Add(vidaToque)) {
		t.Fatal("pasada su vida ya no es del toque")
	}
	if len(ts.activos) != 0 {
		t.Fatalf("se queda apuntado: %v", ts.activos)
	}
}

func TestMarcarQuitaLoQueTraeElEvento(t *testing.T) {
	var ts toques
	e := eventoTocado("ftp", "203.0.113.9", 1)
	e.Detalle = map[string]any{campoToque: "abc12345", "otro": 1}
	if ts.marcar(e, time.Now()) {
		t.Fatal("sin toques no se marca")
	}
	if _, hay := e.Detalle[campoToque]; hay {
		t.Fatal("un atacante podría hacer pasar su evento por una prueba")
	}
	if e.Detalle["otro"] != 1 {
		t.Fatal("se ha llevado lo demás")
	}
}

type informe struct {
	id, detalle string
	ok          bool
}

func recogerInformes() (func(context.Context, string, bool, string) error, func() []informe) {
	var mu sync.Mutex
	var todos []informe
	return func(_ context.Context, id string, ok bool, detalle string) error {
			mu.Lock()
			defer mu.Unlock()
			todos = append(todos, informe{id, detalle, ok})
			return nil
		}, func() []informe {
			mu.Lock()
			defer mu.Unlock()
			return append([]informe(nil), todos...)
		}
}

func TestTocarConectaApuntaElPuertoEInforma(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	vista := make(chan int, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			vista <- c.RemoteAddr().(*net.TCPAddr).Port
			c.Close()
		}
	}()
	puerto := l.Addr().(*net.TCPAddr).Port

	var ts toques
	informar, informes := recogerInformes()
	ts.tocar(context.Background(), []plan.Toque{{ID: "t1", Trampa: "ftp", Direccion: "127.0.0.1", Puerto: puerto, Codigo: "abc12345"}}, conPuertos("ftp", puerto), despliegue.Opciones{}, informar).Wait()

	got := informes()
	if len(got) != 1 || !got[0].ok || got[0].id != "t1" {
		t.Fatalf("informes = %+v", got)
	}
	// La trampa ve el puerto desde el que se conectó el sensor: su evento casa.
	if !ts.marcar(eventoTocado("ftp", "203.0.113.9", <-vista), time.Now()) {
		t.Fatal("el evento del toque no se ha marcado")
	}
}

func TestTocarUnPuertoCerradoLoCuenta(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	puerto := l.Addr().(*net.TCPAddr).Port
	l.Close()

	var ts toques
	informar, informes := recogerInformes()
	ts.tocar(context.Background(), []plan.Toque{{ID: "t1", Trampa: "ftp", Direccion: "127.0.0.1", Puerto: puerto, Codigo: "abc12345"}}, conPuertos("ftp", puerto), despliegue.Opciones{}, informar).Wait()
	got := informes()
	if len(got) != 1 || got[0].ok || got[0].detalle == "" {
		t.Fatalf("informes = %+v", got)
	}
}

func TestTocarDescartaOrdenesMalFormadas(t *testing.T) {
	var ts toques
	informar, informes := recogerInformes()
	ts.tocar(context.Background(), []plan.Toque{
		{ID: "t1", Trampa: "ftp", Direccion: "127.0.0.1", Puerto: 0, Codigo: "x"},
		{ID: "t2", Trampa: "ftp", Direccion: "127.0.0.1", Puerto: 70000, Codigo: "x"},
		{ID: "t3", Trampa: "ftp", Direccion: "", Puerto: 21, Codigo: "x"},
		{ID: "t4", Trampa: "ftp", Direccion: "127.0.0.1", Puerto: 21, Codigo: ""},
	}, enPlan("ftp"), despliegue.Opciones{}, informar).Wait()
	if got := informes(); len(got) != 0 {
		t.Fatalf("informes = %+v", got)
	}
}

func enPlan(ids ...string) []plan.TrampaPlan {
	var r []plan.TrampaPlan
	for _, id := range ids {
		r = append(r, plan.TrampaPlan{ID: id})
	}
	return r
}

// C62 (auditoría 2026-11-27): un toque a una trampa que no está en el plan no abre conexión,
// y uno fallido no cuenta a la consola el texto del error.
func TestTocarSoloTrampasDelPlan(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	aceptadas := make(chan struct{}, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			aceptadas <- struct{}{}
			c.Close()
		}
	}()
	puerto := l.Addr().(*net.TCPAddr).Port
	var ts toques
	informar, informes := recogerInformes()
	ts.tocar(context.Background(), []plan.Toque{{ID: "t1", Trampa: "ajena", Direccion: "127.0.0.1", Puerto: puerto, Codigo: "abc12345"}}, enPlan("ftp"), despliegue.Opciones{}, informar).Wait()
	if got := informes(); len(got) != 0 || len(aceptadas) != 0 {
		t.Fatalf("toque a una trampa fuera del plan: %+v, %d conexiones", got, len(aceptadas))
	}
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	cerrado := l2.Addr().(*net.TCPAddr).Port
	l2.Close()
	ts.tocar(context.Background(), []plan.Toque{{ID: "t2", Trampa: "ftp", Direccion: "127.0.0.1", Puerto: cerrado, Codigo: "abc12345"}}, conPuertos("ftp", cerrado), despliegue.Opciones{}, informar).Wait()
	got := informes()
	if len(got) != 1 || got[0].ok || strings.Contains(got[0].detalle, "127.0.0.1") || strings.Contains(got[0].detalle, "dial") {
		t.Fatalf("informe sin el texto del error: %+v", got)
	}
}

// C62 (fase 0 de la simulación de adversarios): la consola dice a qué trampa,
// pero la dirección y el puerto tienen que ser los de esa trampa en el plan.
// Un toque a otro puerto (aquí, uno que escucha en la misma máquina) no abre
// conexión y se cuenta como no hecho, sin la dirección.
func TestTocarSoloLaDireccionYElPuertoDeLaTrampa(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	aceptadas := make(chan struct{}, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			aceptadas <- struct{}{}
			c.Close()
		}
	}()
	ajeno := l.Addr().(*net.TCPAddr).Port
	var ts toques
	informar, informes := recogerInformes()
	ts.tocar(context.Background(), []plan.Toque{
		{ID: "t1", Trampa: "ftp", Direccion: "127.0.0.1", Puerto: ajeno, Codigo: "abc12345"},
		{ID: "t2", Trampa: "ftp", Direccion: "192.0.2.10", Puerto: 2121, Codigo: "abc12345"},
	}, conPuertos("ftp", 2121), despliegue.Opciones{}, informar).Wait()
	got := informes()
	if len(aceptadas) != 0 {
		t.Fatalf("se ha tocado un puerto que no es de la trampa: %+v", got)
	}
	if len(got) != 2 {
		t.Fatalf("informes = %+v", got)
	}
	for _, i := range got {
		if i.ok || i.detalle != motivoAjeno || strings.Contains(i.detalle, "127.0.0.1") || strings.Contains(i.detalle, "192.0.2.10") {
			t.Fatalf("informe = %+v", i)
		}
	}
}

// conPuertos: una trampa del plan que publica esos puertos TCP.
func conPuertos(id string, puertos ...int) []plan.TrampaPlan {
	tp := plan.TrampaPlan{ID: id, Manifiesto: plan.Manifiesto{Contenedor: &plan.Contenedor{}}}
	for _, p := range puertos {
		tp.Manifiesto.Contenedor.Puertos = append(tp.Manifiesto.Contenedor.Puertos, struct {
			Interno   int    `json:"interno"`
			Expuesto  any    `json:"expuesto"`
			Protocolo string `json:"protocolo"`
			Si        string `json:"si"`
		}{Interno: 21, Expuesto: float64(p), Protocolo: "tcp"})
	}
	return []plan.TrampaPlan{tp}
}

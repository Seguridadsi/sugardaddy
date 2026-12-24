// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/conexiones"
	"github.com/kinomakino/sugardaddy/sensor/internal/despliegue"
	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// La línea que escribe un proceso dentro de Cowrie con la IP que quiere (índice 5 de la
// auditoría de código del 2026-11-27): Cowrie declara conexionEstablecida para todas.
const lineaFabricada = `{"session":"x","protocol":"ssh","src_ip":"203.0.113.77","src_port":1234,"eventid":"login","timestamp":%q,"message":"fabricada"}` + "\n"

func trampaConSesion() plan.TrampaPlan {
	tp := trampaDeCola()
	tp.Manifiesto.Eventos.ConexionEstablecida = true
	return tp
}

// La trampa t1 contesta en 172.18.0.3:2222 por dentro.
var redT1 = map[string]despliegue.RedDeTrampa{"t1": {
	IPs:     map[netip.Addr]bool{netip.MustParseAddr("172.18.0.3"): true},
	Puertos: map[uint16]bool{2222: true},
}}

func fotoCon(desde time.Time, flujos ...conexiones.Flujo) *fotoConexiones {
	return nuevaFoto(desde, conexiones.Salida{Flujos: flujos}, redT1)
}

func flujo(o, r string, p uint16) conexiones.Flujo {
	return conexiones.Flujo{Origen: netip.MustParseAddr(o), Respuesta: netip.MustParseAddr(r), Puerto: p}
}

// eventosDeLaCola lee lo que ha dejado el sensor en su cola de salida.
func eventosDeLaCola(t *testing.T, s *sensor) []evento.Evento {
	t.Helper()
	var es []evento.Evento
	for _, l := range lineasCola(t, s) {
		var e evento.Evento
		if err := json.Unmarshal(l, &e); err != nil {
			t.Fatal(err)
		}
		es = append(es, e)
	}
	return es
}

func escribirFabricada(t *testing.T, ruta string) {
	t.Helper()
	f, err := os.OpenFile(ruta, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fmt.Fprintf(f, lineaFabricada, time.Now().UTC().Format(time.RFC3339))
}

// leerConFoto: el sensor lee la línea (que espera), la máquina mira sus conexiones
// después y el sensor vuelve a leer: el evento sale con lo que vio la máquina.
func leerConFoto(t *testing.T, flujos ...conexiones.Flujo) evento.Evento {
	t.Helper()
	s, registro := sensorDeCola(t, &consolaFalsa{})
	s.plan.Trampas = []plan.TrampaPlan{trampaConSesion()}
	s.sesiones = nuevasSesiones(nil)
	escribirFabricada(t, registro)
	s.leer()
	if es := eventosDeLaCola(t, s); len(es) != 0 {
		t.Fatalf("lo que dice tener sesión espera a que la máquina lo mire; ya en la cola: %+v", es)
	}
	s.sesiones.foto = fotoCon(time.Now(), flujos...)
	s.leer()
	es := eventosDeLaCola(t, s)
	if len(es) != 1 {
		t.Fatalf("eventos en la cola: %d, quería 1", len(es))
	}
	return es[0]
}

func TestUnaSesionQueSoloDiceLaTrampaSaleComoDicha(t *testing.T) {
	// La máquina no vio ninguna conexión de 203.0.113.77 (solo la de otro).
	e := leerConFoto(t, flujo("198.51.100.4", "172.18.0.3", 2222))
	if e.Origen.IP != "203.0.113.77" {
		t.Fatalf("ip = %q", e.Origen.IP)
	}
	if e.ConexionEstablecida || e.Detalle[campoSesion] != sesionDicha {
		t.Fatalf("una sesión que solo dice la trampa salía como establecida: conexion=%v sesion=%v", e.ConexionEstablecida, e.Detalle[campoSesion])
	}
}

func TestUnaSesionQueVioLaMaquinaSaleComoVista(t *testing.T) {
	e := leerConFoto(t, flujo("203.0.113.77", "172.18.0.3", 2222))
	if !e.ConexionEstablecida || e.Detalle[campoSesion] != sesionVista {
		t.Fatalf("conexion=%v sesion=%v, quería establecida y vista", e.ConexionEstablecida, e.Detalle[campoSesion])
	}
}

func TestUnaConexionAOtraTrampaNoConfirma(t *testing.T) {
	// La IP sí se conectó, pero a otro contenedor o a otro puerto.
	e := leerConFoto(t, flujo("203.0.113.77", "172.18.0.9", 2222), flujo("203.0.113.77", "172.18.0.3", 80))
	if e.ConexionEstablecida || e.Detalle[campoSesion] != sesionDicha {
		t.Fatalf("conexion=%v sesion=%v, quería dicha", e.ConexionEstablecida, e.Detalle[campoSesion])
	}
}

func TestSinSesionesNadaSeConfirma(t *testing.T) {
	s, registro := sensorDeCola(t, &consolaFalsa{})
	s.plan.Trampas = []plan.TrampaPlan{trampaConSesion()}
	escribirFabricada(t, registro)
	s.leer()
	es := eventosDeLaCola(t, s)
	if len(es) != 1 || es[0].ConexionEstablecida || es[0].Detalle[campoSesion] != sesionDicha {
		t.Fatalf("sin poder mirar las conexiones, todo sale como dicho: %+v", es)
	}
}

func TestDecidirSesion(t *testing.T) {
	leido := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	nuevo := func(conexion bool, detalle map[string]any) *evento.Evento {
		return &evento.Evento{ID: "e", Origen: evento.Origen{IP: "203.0.113.77"}, ConexionEstablecida: conexion, Detalle: detalle}
	}
	sp := trampaConSesion()
	vista := fotoCon(leido.Add(time.Second), flujo("203.0.113.77", "172.18.0.3", 2222))

	// La trampa no puede escribir la marca del sensor.
	e := nuevo(false, map[string]any{campoSesion: sesionVista})
	if !decidirSesion(sp, e, vista, false, leido, leido) || e.ConexionEstablecida || e.Detalle[campoSesion] != nil {
		t.Fatalf("la marca de la trampa tenía que borrarse: %+v", e)
	}
	// Con una foto de antes de leerlo, espera; pasado el plazo, dicha.
	vieja := fotoCon(leido.Add(-time.Second), flujo("203.0.113.77", "172.18.0.3", 2222))
	if decidirSesion(sp, nuevo(true, nil), vieja, false, leido, leido.Add(time.Second)) {
		t.Fatal("con una foto de antes de leerlo, tenía que esperar")
	}
	e = nuevo(true, nil)
	if !decidirSesion(sp, e, vieja, false, leido, leido.Add(plazoSesion+time.Second)) || e.ConexionEstablecida {
		t.Fatalf("pasado el plazo, dicha: %+v", e)
	}
	// Sin acceso a las conexiones de la máquina, dicha sin esperar.
	e = nuevo(true, nil)
	if !decidirSesion(sp, e, nil, true, leido, leido) || e.ConexionEstablecida || e.Detalle[campoSesion] != sesionDicha {
		t.Fatalf("sin acceso, dicha: %+v", e)
	}
	// Una foto que no se pudo tomar no confirma nada.
	e = nuevo(true, nil)
	if !decidirSesion(sp, e, &fotoConexiones{desde: leido.Add(time.Second)}, false, leido, leido) || e.ConexionEstablecida {
		t.Fatalf("una foto fallida no confirma: %+v", e)
	}
	// La de IP propia no pasa por la red de la máquina: dicha.
	propia := sp
	propia.Manifiesto.Red = &plan.RedTrampa{Modo: "ip-propia"}
	e = nuevo(true, nil)
	if !decidirSesion(propia, e, vista, false, leido, leido) || e.ConexionEstablecida {
		t.Fatalf("IP propia, dicha: %+v", e)
	}
	// La IP de la conexión es la del socket (ipSocket), no la del cuerpo.
	e = nuevo(true, map[string]any{campoIPSocket: "198.51.100.4"})
	if !decidirSesion(sp, e, vista, false, leido, leido) || e.ConexionEstablecida {
		t.Fatalf("con el socket de otra IP, dicha: %+v", e)
	}
	// Con el detalle lleno, la marca no cabe (la consola lo apartaría): sigue sin sesión.
	lleno := map[string]any{}
	for i := range maxDetalle {
		lleno[fmt.Sprint("c", i)] = i
	}
	e = nuevo(true, lleno)
	if !decidirSesion(sp, e, nil, true, leido, leido) || e.ConexionEstablecida || len(e.Detalle) != maxDetalle {
		t.Fatalf("con el detalle lleno, sin sesión y sin pasarse del tope: %d claves", len(e.Detalle))
	}
	// La IPv4 escrita como IPv6 (::ffff:) es la misma.
	e = &evento.Evento{ID: "e", Origen: evento.Origen{IP: "::ffff:203.0.113.77"}, ConexionEstablecida: true}
	if !decidirSesion(sp, e, vista, false, leido, leido) || !e.ConexionEstablecida {
		t.Fatalf("la IPv4 con prefijo de IPv6 tenía que confirmarse: %+v", e)
	}
}

func TestSinAccesoNoSeVuelveAProbarEnUnRato(t *testing.T) {
	ss := nuevasSesiones(func(context.Context, string) (*fotoConexiones, error) {
		return nil, conexiones.ErrNoAccesible
	})
	ctx, cancelar := context.WithCancel(context.Background())
	defer cancelar()
	go ss.correr(ctx)
	ss.pedir <- struct{}{}
	limite := time.Now().Add(5 * time.Second)
	for {
		if _, sin := ss.estado(time.Now()); sin {
			break
		}
		if time.Now().After(limite) {
			t.Fatal("la sonda sin acceso tenía que dejar el sensor sin acceso por un rato")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Lo que llega mientras sale ya, como dicho.
	e := &evento.Evento{ID: "e", Origen: evento.Origen{IP: "203.0.113.77"}, ConexionEstablecida: true}
	if !ss.filtrar("s1", trampaConSesion(), e, time.Now()) || e.ConexionEstablecida {
		t.Fatalf("sin acceso no se espera: %+v", e)
	}
}

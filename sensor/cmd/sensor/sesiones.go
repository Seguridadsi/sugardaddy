// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/conexiones"
	"github.com/kinomakino/sugardaddy/sensor/internal/despliegue"
	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/motor"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// La sesión «establecida» de un evento la dice la trampa, y una trampa tomada puede
// escribir la que quiera con la IP que quiera (ZS-7, índice 5 de la auditoría de código
// del 2026-11-27). El sensor solo la deja pasar como establecida si la máquina ha visto
// por su cuenta una conexión TCP completa de esa IP a esa trampa (conntrack, ver el
// paquete conexiones). Si no la ha visto, o no puede mirarlo, el evento sale sin sesión
// (conexionEstablecida falso) y con detalle.sesion = «dicha»: la consola lo trata como
// una IP dicha, que nunca contiene sola. Nunca al revés: lo que no se pudo comprobar no
// sale como comprobado.
//
// Mirarlo lleva un par de segundos (una sonda en la red de la máquina), así que el
// evento que dice tener sesión espera aquí, en memoria, hasta que haya una foto de las
// conexiones tomada después de leerlo, o hasta el plazo.

const (
	// La clave que pone el sensor en el detalle. La de la línea de la trampa, si la
	// trae, se borra siempre: solo la escribe el sensor.
	campoSesion = "sesion"
	// La máquina vio la conexión completa de esa IP a esa trampa.
	sesionVista = "vista"
	// La trampa dice que hubo sesión y el sensor no lo pudo confirmar.
	sesionDicha = "dicha"
	// Lo que espera como mucho un evento a que se miren las conexiones.
	plazoSesion = time.Minute
	// Entre dos sondas de conexiones, como poco: con ataques seguidos no se crea un
	// contenedor por segundo.
	cadaFotoMin = 5 * time.Second
	// Si la máquina no deja leer sus conexiones, no se vuelve a probar en este rato: lo
	// que llegue mientras sale como dicho sin esperar.
	esperaSinAcceso = 15 * time.Minute
	// Tras otro fallo de la sonda (el motor no contesta), se vuelve a probar antes.
	esperaFallo = 30 * time.Second
	// Lo que se retiene como mucho; lo que no cabe sale ya como dicho.
	maxPorConfirmar = 5000
)

// fotoConexiones es lo que vio la máquina en un momento: las conexiones completas a
// sus contenedores y por dónde contesta cada trampa.
type fotoConexiones struct {
	// Antes de pedirla: lo que se conectó antes de esto está dentro (si no ha caducado).
	desde   time.Time
	ok      bool
	vistas  map[netip.Addr][]conexiones.Flujo
	trampas map[string]despliegue.RedDeTrampa
}

// ve dice si la máquina vio una conexión completa de ip a esa trampa: contestó una
// dirección de la trampa desde uno de sus puertos publicados.
func (f *fotoConexiones) ve(trampa string, ip netip.Addr) bool {
	if f == nil || !f.ok {
		return false
	}
	t, ok := f.trampas[trampa]
	if !ok {
		return false
	}
	for _, x := range f.vistas[ip.Unmap()] {
		if t.IPs[x.Respuesta] && t.Puertos[x.Puerto] {
			return true
		}
	}
	return false
}

func nuevaFoto(desde time.Time, s conexiones.Salida, trampas map[string]despliegue.RedDeTrampa) *fotoConexiones {
	f := &fotoConexiones{desde: desde, ok: true, vistas: map[netip.Addr][]conexiones.Flujo{}, trampas: trampas}
	for _, x := range s.Flujos {
		f.vistas[x.Origen] = append(f.vistas[x.Origen], x)
	}
	return f
}

// decidirSesion deja en el evento lo que ha visto el sensor de su sesión, si ya se
// puede decir. false: hay que esperar a una foto más nueva.
func decidirSesion(sp plan.TrampaPlan, e *evento.Evento, f *fotoConexiones, sinAcceso bool, leido, ahora time.Time) bool {
	// Lo escribe solo el sensor: si la línea de la trampa lo trae, fuera.
	delete(e.Detalle, campoSesion)
	if !e.ConexionEstablecida {
		return true
	}
	dicha := func() bool {
		e.ConexionEstablecida = false
		ponerSesion(e, sesionDicha)
		return true
	}
	// La de IP propia no pasa por la red de la máquina: su conntrack no la ve.
	if sp.Manifiesto.Red != nil {
		return dicha()
	}
	ip, ok := ipDeLaConexion(*e)
	a, err := netip.ParseAddr(ip)
	if !ok || err != nil {
		return dicha()
	}
	if f != nil && f.desde.After(leido) {
		if f.ve(sp.ID, a) {
			ponerSesion(e, sesionVista)
			return true
		}
		return dicha()
	}
	if sinAcceso || ahora.Sub(leido) > plazoSesion {
		return dicha()
	}
	return false
}

// maxDetalle es el tope de claves del detalle en el contrato (evento.schema.json): con
// una más, la consola apartaría el evento a la cuarentena.
const maxDetalle = 64

// ponerSesion deja la marca en el detalle. Con el detalle lleno, sin marca: el evento
// sigue sin sesión (conexionEstablecida falso), que es lo seguro; solo se pierde que
// pueda contenerse con aprobación.
func ponerSesion(e *evento.Evento, v string) {
	if e.Detalle == nil {
		e.Detalle = map[string]any{}
	}
	if len(e.Detalle) >= maxDetalle {
		return
	}
	e.Detalle[campoSesion] = v
}

// porConfirmar es un evento que espera a la foto de las conexiones.
type porConfirmar struct {
	sp    plan.TrampaPlan
	e     evento.Evento
	leido time.Time
}

// sesiones guarda lo que espera y la última foto. La foto la toma su goroutina; lo
// demás lo toca el bucle del sensor.
type sesiones struct {
	mu        sync.Mutex
	foto      *fotoConexiones
	sinAcceso time.Time
	sensor    string
	pedir     chan struct{}
	esperan   []porConfirmar
	ids       map[string]bool
	tomar     func(ctx context.Context, sensor string) (*fotoConexiones, error)
	avisado   bool
}

func nuevasSesiones(tomar func(ctx context.Context, sensor string) (*fotoConexiones, error)) *sesiones {
	return &sesiones{pedir: make(chan struct{}, 1), ids: map[string]bool{}, tomar: tomar}
}

// estado: la foto de ahora y si la máquina no deja mirar (por un rato).
func (ss *sesiones) estado(ahora time.Time) (*fotoConexiones, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.foto, ahora.Before(ss.sinAcceso)
}

// filtrar decide la sesión de un evento recién leído. Lo que ya se puede decir vuelve
// (true); lo que tiene que esperar se queda y se pide una foto.
func (ss *sesiones) filtrar(sensor string, sp plan.TrampaPlan, e *evento.Evento, ahora time.Time) bool {
	foto, sinAcceso := ss.estado(ahora)
	if ss.ids[e.ID] {
		// Ya espera (el registro se ha vuelto a leer): no se duplica.
		return false
	}
	if len(ss.esperan) >= maxPorConfirmar {
		sinAcceso = true
	}
	if decidirSesion(sp, e, foto, sinAcceso, ahora, ahora) {
		return true
	}
	ss.esperan = append(ss.esperan, porConfirmar{sp: sp, e: *e, leido: ahora})
	ss.ids[e.ID] = true
	ss.mu.Lock()
	ss.sensor = sensor
	ss.mu.Unlock()
	select {
	case ss.pedir <- struct{}{}:
	default:
	}
	return false
}

// listos saca lo que ya se puede decidir, en el orden en que se leyó. Con todo, lo
// decide ya (sin foto nueva, como dicho): al parar el sensor.
func (ss *sesiones) listos(ahora time.Time, todo bool) []porConfirmar {
	if len(ss.esperan) == 0 {
		return nil
	}
	foto, sinAcceso := ss.estado(ahora)
	var r, siguen []porConfirmar
	for _, x := range ss.esperan {
		if decidirSesion(x.sp, &x.e, foto, sinAcceso || todo, x.leido, ahora) {
			r = append(r, x)
			delete(ss.ids, x.e.ID)
			continue
		}
		siguen = append(siguen, x)
	}
	ss.esperan = siguen
	return r
}

// correr toma una foto cada vez que se pide, con su ritmo y sus esperas.
func (ss *sesiones) correr(ctx context.Context) {
	var ultima time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ss.pedir:
		}
		if d := cadaFotoMin - time.Since(ultima); d > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			}
		}
		ss.mu.Lock()
		sensor, sinAcceso := ss.sensor, time.Now().Before(ss.sinAcceso)
		ss.mu.Unlock()
		if sinAcceso {
			continue
		}
		ultima = time.Now()
		f, err := ss.tomar(ctx, sensor)
		ss.mu.Lock()
		switch {
		case err == nil:
			ss.foto, ss.avisado = f, false
		case errors.Is(err, conexiones.ErrNoAccesible):
			ss.foto, ss.sinAcceso = &fotoConexiones{desde: ultima}, time.Now().Add(esperaSinAcceso)
			if !ss.avisado {
				slog.Warn("the sensor cannot read the connections of this machine: sessions that decoys report are sent as not confirmed", "err", err)
				ss.avisado = true
			}
		default:
			ss.foto, ss.sinAcceso = &fotoConexiones{desde: ultima}, time.Now().Add(esperaFallo)
			slog.Warn("could not read the connections of this machine: sessions that decoys report are sent as not confirmed", "err", err)
		}
		ss.mu.Unlock()
	}
}

// fotoConexiones mira las conexiones de la máquina con la sonda y por dónde contesta
// cada trampa en marcha.
func (s *sensor) fotoConexiones(ctx context.Context, sensor string) (*fotoConexiones, error) {
	if s.docker == nil || s.opc.ImagenSonda == "" || sensor == "" {
		return nil, conexiones.ErrNoAccesible
	}
	desde := time.Now()
	sal, err := motor.Conexiones(ctx, s.docker, s.opc.ImagenSonda, sensor)
	if err != nil {
		return nil, err
	}
	trampas, err := despliegue.RedesDeTrampas(ctx, s.docker, sensor)
	if err != nil {
		return nil, err
	}
	return nuevaFoto(desde, sal, trampas), nil
}

// filtrarSesion: ver sesiones.filtrar. Sin sesiones (las pruebas), nada se confirma.
func (s *sensor) filtrarSesion(sp plan.TrampaPlan, e *evento.Evento) bool {
	ahora := time.Now()
	if s.sesiones == nil || s.cerrando {
		return decidirSesion(sp, e, nil, true, ahora, ahora)
	}
	return s.sesiones.filtrar(s.plan.Sensor, sp, e, ahora)
}

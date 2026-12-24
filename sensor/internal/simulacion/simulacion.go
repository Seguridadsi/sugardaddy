// SPDX-License-Identifier: AGPL-3.0-only

// Package simulacion: la simulación de adversarios es una PIEZA DE CLOUD. En la edición
// Community no se crea ningún simulador: aquí queda solo lo que el sensor y sd-motor esperan.
package simulacion

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/actualizador"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

const (
	Disponible = false
	Servicio   = "simulador"
)

type Motor struct {
	Datos          string
	Confianza      actualizador.Confianza
	Imagen         func() string
	Prueba         func(plan.Prueba) bool
	UsuarioImagen  func(imagen string) (string, error)
	PuertosTrampas func(sensor string) (map[int]bool, error)
	Ahora          func() time.Time
}

// Hook nil: sd-motor no crea ningún simulador.
func (Motor) Hook() func(map[string]any, string) error { return nil }

type Gestor struct {
	Docker *docker.Cliente
	Sensor string
	Datos  string
	Imagen func() string
	Token  func() string
}

func (*Gestor) Vuelta(context.Context, *plan.Simulacion) error { return nil }

// Registro: sin simulador no hay registro exacto que mandar.
func (*Gestor) Registro(context.Context, func(context.Context, string, []json.RawMessage) error) error {
	return nil
}

// Destinos: sd-motor lo usa al arrancar un simulador, que aquí nunca se crea.
func Destinos(string) ([]int, error) {
	return nil, errors.New("adversary simulation comes with Sugardaddy Cloud")
}

// Alcance y PuertosDestinos: los usa el cortafuegos del simulador (fase 4), que aquí nunca se crea.
func Alcance(string) ([]netip.Prefix, error) {
	return nil, errors.New("adversary simulation comes with Sugardaddy Cloud")
}

func PuertosDestinos(string) ([]int, error) {
	return nil, errors.New("adversary simulation comes with Sugardaddy Cloud")
}

// ReleIPs: lo usa sd-motor con la baliza del simulador, que aquí nunca se crea.
func ReleIPs(string) ([]netip.Addr, error) {
	return nil, errors.New("adversary simulation comes with Sugardaddy Cloud")
}

func (*Gestor) EnCurso() (string, string) { return "", "" }

func (*Gestor) Marcar(e *evento.Evento) bool {
	if e.Detalle != nil {
		delete(e.Detalle, "ejercicio")
	}
	return false
}

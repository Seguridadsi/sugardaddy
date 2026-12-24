// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/accesos"
	"github.com/kinomakino/sugardaddy/sensor/internal/adaptador"
	"github.com/kinomakino/sugardaddy/sensor/internal/despliegue"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// socketsDeAccesos: las trampas del plan a las que la consola da claves de accesos
// cebo (solo a las que piden ${sd.accesos}), cada una en la carpeta de registros
// que ve su contenedor.
func socketsDeAccesos(o despliegue.Opciones, p plan.Plan) map[string]accesos.Trampa {
	ts := map[string]accesos.Trampa{}
	for _, sp := range p.Trampas {
		if sp.Accesos != "" {
			ts[sp.ID] = accesos.Trampa{Dir: despliegue.Registros(o, sp.ID), Claves: sp.Accesos}
		}
	}
	return ts
}

// apuntarAccesosDeMas deja para la siguiente lectura el evento de una trampa que se
// ha pasado del tope de preguntas (lo llama la goroutina de su socket).
func (s *sensor) apuntarAccesosDeMas(trampa string, preguntas int) {
	s.muPlan.Lock()
	p := s.plan
	s.muPlan.Unlock()
	if p == nil {
		return
	}
	for _, sp := range p.Trampas {
		if sp.ID != trampa {
			continue
		}
		e := adaptador.AccesosDeMas(p.Sensor, sp, preguntas, time.Now())
		s.muReclamadas.Lock()
		if len(s.reclamadas) < maxReclamadas {
			s.reclamadas = append(s.reclamadas, e)
		}
		s.muReclamadas.Unlock()
		return
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

// Los eventos del motor, solo los de falta de memoria de las trampas (docs/diseno/falta-de-memoria-oom.md).
//
// Docker pone OOMKilled a falso en cuanto la política de reinicio vuelve a arrancar el contenedor
// (~100 ms), así que el sensor casi nunca ve la bandera. Lo que sí queda es el evento «oom» de
// GET /events, con su hora. Pero /events es el flujo de todo lo que pasa en la máquina (también de
// contenedores que no son nuestros), así que la ruta se deja con el filtro puesto POR sd-motor:
// quien pide no elige tipo, evento ni etiqueta (lo que mande en «filters» se descarta), no puede
// pedir el futuro ni un final (until) y el flujo se corta solo a los TopeFlujoEventos para que el
// sensor lo reabra. Es lectura de metadatos de contenedores propios (nombre, etiquetas, hora), no
// da acceso a nada que no diera ya GET /containers/<id>/json.

const (
	// TopeFlujoEventos: lo que dura como mucho un flujo; el sensor reabre con since=<última hora>.
	TopeFlujoEventos = 10 * time.Minute
	// TopeFlujosAbiertos: cuántos flujos a la vez. El sensor abre uno; los demás serían abuso.
	TopeFlujosAbiertos = 2
	// La etiqueta con la que sd-motor marca lo suyo y a la que se limita el filtro.
	etiquetaEventos = EtiquetaTrampa
)

var desdeNumerico = regexp.MustCompile(`^[0-9]{1,12}(\.[0-9]{1,9})?$`)

// FiltroEventos: el filtro que sd-motor pone siempre, pida lo que pida el sensor.
func FiltroEventos() string {
	b, _ := json.Marshal(map[string][]string{
		"type":  {"container"},
		"event": {"oom"},
		"label": {etiquetaEventos},
	})
	return string(b)
}

// consultaEventos: la consulta que llega a Docker. Solo «since», si es una hora en segundos que no
// está en el futuro; «until» se rechaza y cualquier otro parámetro se descarta.
func consultaEventos(q url.Values, ahora time.Time) (string, error) {
	if q.Has("until") {
		return "", rechazar("events cannot be requested with an end time")
	}
	salida := url.Values{"filters": {FiltroEventos()}}
	if v := q.Get("since"); v != "" {
		if !desdeNumerico.MatchString(v) {
			return "", rechazar("since must be a time in seconds")
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f > float64(ahora.Unix())+1 {
			return "", rechazar("since cannot be in the future")
		}
		salida.Set("since", v)
	}
	return salida.Encode(), nil
}

func (s *Servidor) eventos(w http.ResponseWriter, r *http.Request) error {
	cq, err := consultaEventos(r.URL.Query(), time.Now())
	if err != nil {
		return err
	}
	if s.flujos.Add(1) > TopeFlujosAbiertos {
		s.flujos.Add(-1)
		return rechazar("too many event streams are open")
	}
	defer s.flujos.Add(-1)
	r.URL.RawQuery = cq
	ctx, cancelar := context.WithTimeout(r.Context(), TopeFlujoEventos)
	defer cancelar()
	s.proxy.ServeHTTP(w, r.WithContext(ctx))
	return nil
}

// SPDX-License-Identifier: AGPL-3.0-only

package consola

import (
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
)

// ProtocoloSensor es el protocolo agente-consola que habla este sensor
// (PROTOCOLO_SENSOR de apps/consola/src/lib/compatibilidad.ts). Sube cuando un
// cambio ya no es aditivo.
const ProtocoloSensor = 1

// Motivos de falta de compatibilidad que el sensor informa. Códigos estables.
const (
	CompatVersionBaja     = "compat.below-minimum"
	CompatProtocoloOtro   = "compat.protocol-differs"
	cabeceraProtocolo     = "Sugardaddy-Protocol"
	cabeceraMinima        = "Sugardaddy-Min-Version"
	topeCabeceraProtocolo = 6
	topeCabeceraVersion   = 32
)

var (
	// Solo X.Y.Z de cifras (con sufijo de prerrelease acotado): nada más se acepta.
	reVersionConsola   = regexp.MustCompile(`^(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?:-[0-9A-Za-z.]{1,16})?$`)
	reProtocoloConsola = regexp.MustCompile(`^[0-9]{1,4}$`)
)

// Compatibilidad es lo que la consola dijo de versiones en su última respuesta
// del plan. Los campos vacíos son «no lo dijo» (consola anterior) o «dijo algo
// inválido» (se ignora).
type Compatibilidad struct {
	Protocolo int    // 0: no lo dijo
	Minima    string // "": no la dijo
}

// leerCompatibilidad lee las dos cabeceras con el cuidado de que vienen de la
// red: tope de longitud y formato estricto; lo hostil o malformado se ignora.
func leerCompatibilidad(h http.Header) Compatibilidad {
	var c Compatibilidad
	if v := h.Get(cabeceraProtocolo); len(v) <= topeCabeceraProtocolo && reProtocoloConsola.MatchString(v) {
		c.Protocolo, _ = strconv.Atoi(v)
	}
	if v := h.Get(cabeceraMinima); len(v) <= topeCabeceraVersion && reVersionConsola.MatchString(v) {
		c.Minima = v
	}
	return c
}

func partesVersion(v string) ([3]int, bool) {
	var p [3]int
	m := reVersionConsola.FindStringSubmatch(v)
	if m == nil {
		return p, false
	}
	for i := 0; i < 3; i++ {
		p[i], _ = strconv.Atoi(m[i+1])
	}
	return p, true
}

// Problema devuelve el código de por qué este sensor (de versión `version`) no
// encaja con la consola, o "" si encaja o no se sabe. Una versión del sensor que
// no es X.Y.Z (dev, vacía) nunca da problema de versión.
func (c Compatibilidad) Problema(version string) string {
	if c.Protocolo != 0 && c.Protocolo != ProtocoloSensor {
		return CompatProtocoloOtro
	}
	if c.Minima != "" {
		if a, ok := partesVersion(version); ok {
			b, _ := partesVersion(c.Minima)
			for i := 0; i < 3; i++ {
				if a[i] != b[i] {
					if a[i] < b[i] {
						return CompatVersionBaja
					}
					break
				}
			}
		}
	}
	return ""
}

// anotarCompatibilidad guarda lo que dijo la consola y lo anota en el registro
// cuando el problema cambia (no en cada plan).
func (c *Cliente) anotarCompatibilidad(h http.Header) {
	nueva := leerCompatibilidad(h)
	c.planMu.Lock()
	antes := c.compat.Problema(c.Version)
	c.compat = nueva
	ahora := nueva.Problema(c.Version)
	c.planMu.Unlock()
	if ahora != antes && ahora != "" {
		slog.Warn("this sensor does not match the console; it keeps working",
			"motivo", ahora, "sensor_version", c.Version, "sensor_protocol", ProtocoloSensor,
			"console_protocol", nueva.Protocolo, "console_min_version", nueva.Minima)
	}
}

// Compatibilidad es lo último que la consola dijo de versiones.
func (c *Cliente) Compatibilidad() Compatibilidad {
	c.planMu.Lock()
	defer c.planMu.Unlock()
	return c.compat
}

// ProblemaDeCompatibilidad es el código de falta de compatibilidad actual, o "".
func (c *Cliente) ProblemaDeCompatibilidad() string {
	c.planMu.Lock()
	defer c.planMu.Unlock()
	return c.compat.Problema(c.Version)
}

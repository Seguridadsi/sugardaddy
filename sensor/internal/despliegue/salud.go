// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/salud"
)

// SaludTrampas dice cómo están los contenedores de las trampas de este sensor
// (docs/diseno/salud.md): en marcha o no, su estado y cuántas veces los ha
// reiniciado el motor. Una llamada para la lista y una por contenedor para sus
// reinicios, que la lista no da.
func SaludTrampas(ctx context.Context, d *docker.Cliente, sensor string) ([]salud.Trampa, error) {
	lista, err := d.ListarConEtiqueta(ctx, etiquetaSensor+"="+sensor)
	if err != nil {
		return nil, err
	}
	cs := make([]salud.Contenedor, 0, len(lista))
	for _, c := range lista {
		de := c.Labels[etiquetaTrampa]
		if de == "" {
			de = c.Labels[etiquetaAntigua]
		}
		if de == "" {
			continue
		}
		cs = append(cs, contenedorSalud(ctx, d, de, c))
	}
	return sumarCaidas(salud.Agrupar(cs), reloj()), nil
}

// caidas: lo que el sensor sabía de los contenedores de una trampa que ha rehecho porque
// dejaron de correr. El sensor rehace en el siguiente ciclo (10 s) a un contenedor que no
// está «running» —también al que el motor tiene en espera entre reinicios—, y con él se
// van la cuenta de reinicios del motor y su OOMKilled: una trampa que se cae en bucle
// aparecía siempre con 0 o 1 reinicios, y la falta de memoria solo se veía los 100 ms
// que el motor tarda en volver a arrancarla. Aquí se acumulan, por trampa y mientras
// viva el sensor, para que la cuenta que sube la muestra no baje nunca.
var caidas = struct {
	sync.Mutex
	m map[string]*caida
}{m: map[string]*caida{}}

type caida struct {
	reinicios  int
	sinMemoria time.Time
}

// ventanaSinMemoria: cuánto se sigue diciendo que la mató la falta de memoria. La consola
// mira los reinicios de la última media hora (MINUTOS_REINICIOS) y apunta solo si se ha
// parado en ella.
const ventanaSinMemoria = 30 * time.Minute

// anotarCaida apunta, antes de rehacerlo, lo que dice el motor de un contenedor caído: sus
// reinicios más la caída que lo para ahora, y si fue por falta de memoria.
func anotarCaida(ctx context.Context, d *docker.Cliente, trampa string, c docker.Contenedor) {
	r := contenedorSalud(ctx, d, trampa, c)
	caidas.Lock()
	defer caidas.Unlock()
	x := caidas.m[trampa]
	if x == nil {
		x = &caida{}
		caidas.m[trampa] = x
	}
	x.reinicios += r.Reinicios + 1
	if r.SinMemoria {
		x.sinMemoria = reloj()
	}
}

// sumarCaidas pone en la muestra lo acumulado de los contenedores que ya no están.
func sumarCaidas(ts []salud.Trampa, ahora time.Time) []salud.Trampa {
	caidas.Lock()
	defer caidas.Unlock()
	for i := range ts {
		x := caidas.m[ts[i].ID]
		if x == nil {
			continue
		}
		ts[i].Reinicios += x.reinicios
		if !x.sinMemoria.IsZero() && ahora.Sub(x.sinMemoria) < ventanaSinMemoria {
			ts[i].SinMemoria = true
			ts[i].SinMemoriaDesde = x.sinMemoria.UTC().Format(time.RFC3339)
		}
	}
	return ts
}

// topeCaidas: trampas distintas que se recuerdan a la vez en el mapa de caídas.
const topeCaidas = 4096

// anotarMemoria apunta que el motor mató a la trampa por falta de memoria a esa hora (evento
// «oom»; docs/diseno/falta-de-memoria-oom.md). Es lo que de verdad dice que fue la memoria: la
// bandera OOMKilled de inspect se borra en cuanto la política de reinicio arranca el contenedor.
func anotarMemoria(trampa string, hora time.Time) {
	caidas.Lock()
	defer caidas.Unlock()
	x := caidas.m[trampa]
	if x == nil {
		// El nombre viene de una etiqueta de un evento del motor: con tope, para que un motor
		// roto o un nombre enorme no hagan crecer el mapa sin fin.
		if len(trampa) > 128 || len(caidas.m) >= topeCaidas {
			return
		}
		x = &caida{}
		caidas.m[trampa] = x
	}
	if hora.After(x.sinMemoria) {
		x.sinMemoria = hora
	}
}

// Esperas entre reaperturas del flujo de eventos si falla (retroceso hasta el tope).
var (
	esperaEventosMin = 2 * time.Second
	esperaEventosMax = time.Minute
)

// VigilarMemoria lee del motor, hasta que se cancele el contexto, los eventos «oom» de las
// trampas y los anota para la muestra de salud. Si el flujo se corta (sd-motor lo cierra a los
// 10 minutos, o el motor se reinicia) lo reabre desde la última hora vista; al arrancar mira
// atrás la ventana de la muestra, para no olvidar lo que pasó con el sensor parado.
func VigilarMemoria(ctx context.Context, d *docker.Cliente) {
	desde := reloj().Add(-ventanaSinMemoria)
	espera := esperaEventosMin
	for ctx.Err() == nil {
		abierto := reloj()
		err := d.EventosOOM(ctx, desde, func(e docker.EventoOOM) {
			anotarMemoria(e.Trampa, e.Hora)
			if e.Hora.After(desde) {
				desde = e.Hora
			}
		})
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			// Un flujo sano que llegó a su fin: lo anterior ya se leyó, se reabre desde que se abrió
			// (con dos segundos de margen: «since» va en segundos) tras la espera mínima.
			if t := abierto.Add(-2 * time.Second); t.After(desde) {
				desde = t
			}
			espera = esperaEventosMin
		} else {
			slog.Debug("could not read the container engine events", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(espera):
		}
		if espera *= 2; espera > esperaEventosMax {
			espera = esperaEventosMax
		}
	}
}

func contenedorSalud(ctx context.Context, d *docker.Cliente, trampa string, c docker.Contenedor) salud.Contenedor {
	r := salud.Contenedor{Trampa: trampa, Principal: true, Estado: c.State}
	ins, err := d.Inspeccionar(ctx, c.ID)
	if err != nil {
		return r
	}
	if n, ok := ins["RestartCount"].(float64); ok && n >= 0 {
		r.Reinicios = int(n)
	}
	estado, _ := ins["State"].(map[string]any)
	if s, ok := estado["Status"].(string); ok && s != "" {
		r.Estado = s
	}
	if s, ok := estado["StartedAt"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil && t.Year() > 2000 {
			r.Desde = t
		}
	}
	// OOMKilled de inspect solo vale con el contenedor parado: si corre y lo trae puesto, murió un
	// proceso hijo y el contenedor no se ha reiniciado desde entonces, así que la bandera no se
	// borraría nunca y avisaría para siempre. Esa muerte la dicen los eventos «oom», con su hora.
	if oom, ok := estado["OOMKilled"].(bool); ok && r.Estado != "running" {
		r.SinMemoria = oom
	}
	if h, ok := estado["Health"].(map[string]any); ok {
		r.Saludable, _ = h["Status"].(string)
	}
	return r
}

// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/adaptador"
	"github.com/kinomakino/sugardaddy/sensor/internal/despliegue"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
	"github.com/kinomakino/sugardaddy/sensor/internal/seguidor"
	"github.com/kinomakino/sugardaddy/sensor/internal/toque"
)

// soloCanario: -solo-canario, desplegarla y tocarla sin atacarla.
var soloCanario bool

const (
	// Lo que se insiste: la trampa recién desplegada puede tardar en escuchar
	// más que su «arranque», y el proxy de Docker acepta la conexión aunque la
	// trampa aún no escuche (y la cierra). En un nodo lleva horas en marcha.
	plazoCanario = 60 * time.Second
	// Cada cuánto se repite el toque mientras no llega su evento.
	repetirCanario = 5 * time.Second
)

// probarCanario hace a la trampa recién desplegada, antes de atacarla, el mismo
// toque que le hará el canario de la consola cada 6 horas (internal/toque, con
// la forma de su manifiesto) y comprueba que da al menos un evento: si no, en
// un nodo saldría el aviso «no detecta» aunque funcione. Mientras no llega, se
// repite (ver plazoCanario). Devuelve hasta dónde leyó el registro: los ataques
// siguen desde ahí.
func probarCanario(ctx context.Context, sensor string, trampa plan.TrampaPlan, escucha, ruta string) (seguidor.Posicion, error) {
	var pos seguidor.Posicion
	puerto, ok := despliegue.PrimerPuertoTCP(trampa, 0)
	if !ok {
		fmt.Println("canario: no publica ningún puerto TCP en el anfitrión; no se toca")
		return pos, nil
	}
	f := trampa.Manifiesto.Contenedor.Toque
	forma := "tcp"
	if f != nil {
		forma = strings.TrimSpace(f.Protocolo + " " + f.Ruta)
	}
	fin := time.Now().Add(plazoCanario)
	toques := 0
	var ultimo error
	for {
		if err := toque.Tocar(ctx, f, escucha, puerto, nil); err != nil {
			ultimo = err
		} else {
			ultimo = nil
			toques++
		}
		otra := time.Now().Add(repetirCanario)
		for time.Now().Before(otra) {
			lineas, nueva, _, err := seguidor.Seguir(ruta, pos)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return pos, fmt.Errorf("canario: registro: %w", err)
			}
			if err == nil {
				pos = nueva
			}
			for _, l := range lineas {
				e, err := adaptador.Adaptar(sensor, trampa, l)
				if err != nil {
					continue
				}
				fmt.Printf("canario: el toque %s a %s:%d da evento (toques: %d)\n", forma, escucha, puerto, toques)
				fmt.Printf("  canario: %-13s %-8s %s:%d %s\n", e.Accion, e.Severidad, e.Origen.IP, e.Origen.Puerto, resumen(e.Detalle))
				return pos, nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		if time.Now().After(fin) {
			if ultimo != nil {
				return pos, fmt.Errorf("canario: el toque (%s) a %s:%d no sale: %w", forma, escucha, puerto, ultimo)
			}
			return pos, fmt.Errorf("canario: el toque (%s) no da ningún evento en %s (%d toques); en un nodo el canario la daría por muerta. Si solo apunta una petición de su protocolo, declara contenedor.toque en su manifiesto", forma, plazoCanario, toques)
		}
	}
}

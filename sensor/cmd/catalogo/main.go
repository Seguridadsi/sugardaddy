// SPDX-License-Identifier: AGPL-3.0-only

// catalogo calcula las huellas del catálogo firmado (SEN-3, docs/diseno/claves-y-catalogo.md)
// con el mismo código que usa el sensor para comprobarlas. Lee de la entrada estándar
// {"<módulo>": [<manifiesto>, …]}, los manifiestos tal como los proyecta la consola para el
// sensor (uno por cada imagen posible), y escribe {"<módulo>": ["<huella>", …]}.
//
//	go run ./cmd/catalogo < manifiestos.json > catalogo.json
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"

	"github.com/kinomakino/sugardaddy/sensor/internal/catalogo"
)

func main() {
	var entrada map[string][]json.RawMessage
	if err := json.NewDecoder(os.Stdin).Decode(&entrada); err != nil {
		fmt.Fprintln(os.Stderr, "catalogo: la entrada no es {módulo: [manifiesto, …]}:", err)
		os.Exit(1)
	}
	salida := make(map[string][]string, len(entrada))
	for modulo, ms := range entrada {
		var hs []string
		for _, m := range ms {
			h, err := huellaDe(m)
			if err != nil {
				fmt.Fprintf(os.Stderr, "catalogo: %s: %v\n", modulo, err)
				os.Exit(1)
			}
			var id struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(m, &id)
			if id.ID != modulo {
				fmt.Fprintf(os.Stderr, "catalogo: el manifiesto de %s dice ser %q\n", modulo, id.ID)
				os.Exit(1)
			}
			if !slices.Contains(hs, h) {
				hs = append(hs, h)
			}
		}
		salida[modulo] = hs
	}
	if err := json.NewEncoder(os.Stdout).Encode(salida); err != nil {
		os.Exit(1)
	}
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// huellaDe: la de un manifiesto para el sensor, con su propio código. Las pruebas en el equipo
// por Intune (tipo prueba-equipo, docs/diseno/simulacion-intune.md) no pasan por el sensor:
// las coteja la consola antes de mandarlas, con la huella que ella calcula
// (validacion/pruebas-equipo.ts). Aquí llegan solo con su id y esa huella, y se copia tal cual.
func huellaDe(m json.RawMessage) (string, error) {
	var p struct {
		ID     string `json:"id"`
		Tipo   string `json:"tipo"`
		Huella string `json:"huella"`
	}
	d := json.NewDecoder(bytes.NewReader(m))
	if err := json.Unmarshal(m, &p); err == nil && p.Tipo == "prueba-equipo" {
		d.DisallowUnknownFields()
		if err := d.Decode(&p); err != nil {
			return "", err
		}
		if !hex64.MatchString(p.Huella) {
			return "", fmt.Errorf("prueba-equipo sin huella sha256")
		}
		return p.Huella, nil
	}
	return catalogo.HuellaDeTexto(m)
}

// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"slices"
	"testing"
)

// C18: el acompañante de la darknet recibe sus redes oscuras, para dejar salir solo esas IP y
// las de la interfaz; el de las demás trampas de enlace, solo el BPF.
func TestCapturaConRedesOscuras(t *testing.T) {
	if c := configCaptura("img", "d", "c", "BPF", "10.0.0.0/24"); !slices.Equal(lista(c["Cmd"]), []string{"captura", "BPF", "10.0.0.0/24"}) {
		t.Fatalf("darknet: %v", c["Cmd"])
	}
	if c := configCaptura("img", "e", "c", "BPF", ""); !slices.Equal(lista(c["Cmd"]), []string{"captura", "BPF"}) {
		t.Fatalf("escaneo: %v", c["Cmd"])
	}
}

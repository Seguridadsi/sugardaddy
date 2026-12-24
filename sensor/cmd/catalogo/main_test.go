// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
)

// Una prueba en el equipo (tipo prueba-equipo) no la mira el sensor, sino la consola antes de
// mandarla a Intune: su huella la calcula la consola y aquí solo se comprueba su forma.
func TestHuellaPruebaEquipo(t *testing.T) {
	h := strings.Repeat("ab", 32)
	got, err := huellaDe([]byte(`{"id":"atomic-x","tipo":"prueba-equipo","huella":"` + h + `"}`))
	if err != nil || got != h {
		t.Fatalf("huella %q, error %v", got, err)
	}
	for _, malo := range []string{
		`{"id":"atomic-x","tipo":"prueba-equipo","huella":"XYZ"}`,
		`{"id":"atomic-x","tipo":"prueba-equipo"}`,
		`{"id":"atomic-x","tipo":"prueba-equipo","huella":"` + h + `","ejecutar":"x"}`,
	} {
		if _, err := huellaDe([]byte(malo)); err == nil {
			t.Errorf("aceptó %s", malo)
		}
	}
}

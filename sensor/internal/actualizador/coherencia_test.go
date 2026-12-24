// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"strings"
	"testing"
	"time"
)

func marcaConCabeza(emitida time.Time, tamano int64, raiz, origen string) *MarcaVista {
	return &MarcaVista{
		Origen: origen,
		Marca: Marca{
			Emitida:  emitida.Format(time.RFC3339),
			Caduca:   emitida.Add(24 * time.Hour).Format(time.RFC3339),
			Registro: &CabezaRegistro{Tamano: tamano, Raiz: raiz},
		},
	}
}

func TestCabezasIncoherentes(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ra, rb := strings.Repeat("a", 64), strings.Repeat("b", 64)
	casos := []struct {
		nombre  string
		a, b    *MarcaVista
		esperar string
	}{
		{"misma cabeza", marcaConCabeza(t0, 5, ra, "estatica"), marcaConCabeza(t0.Add(time.Hour), 5, ra, "panel"), ""},
		{"el registro crece", marcaConCabeza(t0, 5, ra, "guardada"), marcaConCabeza(t0.Add(time.Hour), 6, rb, "estatica"), ""},
		{"mismo tamaño, otra raíz", marcaConCabeza(t0, 5, ra, "estatica"), marcaConCabeza(t0.Add(time.Hour), 5, rb, "panel"), "forked"},
		{"mismo tamaño y fecha, otra raíz", marcaConCabeza(t0, 5, ra, "estatica"), marcaConCabeza(t0, 5, rb, "panel"), "forked"},
		{"la nueva encoge", marcaConCabeza(t0, 9, ra, "guardada"), marcaConCabeza(t0.Add(time.Hour), 7, rb, "panel"), "shrank"},
		{"la nueva encoge, al revés", marcaConCabeza(t0.Add(time.Hour), 7, rb, "panel"), marcaConCabeza(t0, 9, ra, "guardada"), "shrank"},
		// Un panel atrasado (marca vieja con menos entradas) no es incoherencia.
		{"panel atrasado", marcaConCabeza(t0.Add(time.Hour), 9, ra, "estatica"), marcaConCabeza(t0, 7, rb, "panel"), ""},
		{"sin cabeza", &MarcaVista{Marca: Marca{Emitida: t0.Format(time.RFC3339)}}, marcaConCabeza(t0, 5, ra, "panel"), ""},
		{"nil", nil, marcaConCabeza(t0, 5, ra, "panel"), ""},
	}
	for _, c := range casos {
		got := CabezasIncoherentes(c.a, c.b)
		if c.esperar == "" && got != "" || c.esperar != "" && !strings.Contains(got, c.esperar) {
			t.Errorf("%s: esperaba %q, salió %q", c.nombre, c.esperar, got)
		}
	}
}

func TestRevisarCoherenciaBloqueaElRegistro(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	v := &Vigia{}
	v.revisarCoherencia(marcaConCabeza(t0, 5, strings.Repeat("a", 64), "estatica"), nil, marcaConCabeza(t0.Add(time.Hour), 5, strings.Repeat("b", 64), "panel"))
	if v.incoherencia == "" {
		t.Fatal("tenía que ver la bifurcación")
	}
	v.revisarCoherencia(marcaConCabeza(t0, 5, strings.Repeat("a", 64), "estatica"))
	if v.incoherencia != "" {
		t.Fatalf("con una sola marca no hay nada que comparar: %q", v.incoherencia)
	}
}

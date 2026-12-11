package actualizador

import (
	"fmt"
	"testing"
)

func lineasPrueba(n int) []string {
	l := make([]string, n)
	for i := range l {
		l[i] = fmt.Sprintf(`{"n":%d,"tipo":"version"}`, i)
	}
	return l
}

func TestConsistenciaTodosLosTamanos(t *testing.T) {
	l := lineasPrueba(40)
	for n := 1; n <= len(l); n++ {
		for m := 0; m <= n; m++ {
			p := PruebaConsistencia(l[:n], m)
			if !Consistente(int64(m), int64(n), RaizDe(l[:m]), RaizDe(l[:n]), p) {
				t.Fatalf("m=%d n=%d: la prueba buena no vale", m, n)
			}
		}
	}
}

func TestConsistenciaRechazaRegistroReescrito(t *testing.T) {
	l := lineasPrueba(40)
	otro := append([]string{}, l...)
	otro[3] = `{"n":3,"tipo":"version","x":1}` // historia cambiada, dentro de lo ya visto
	for _, c := range [][2]int{{5, 9}, {8, 40}, {13, 40}, {39, 40}} {
		m, n := c[0], c[1]
		p := PruebaConsistencia(otro[:n], m)
		if Consistente(int64(m), int64(n), RaizDe(l[:m]), RaizDe(otro[:n]), p) {
			t.Fatalf("m=%d n=%d: acepta un registro con la historia reescrita", m, n)
		}
	}
	p := PruebaConsistencia(l, 13)
	ra, rb := RaizDe(l[:13]), RaizDe(l)
	if !Consistente(13, 40, ra, rb, p) {
		t.Fatal("la buena no vale")
	}
	if Consistente(13, 40, ra, rb, p[1:]) || Consistente(13, 40, ra, rb, append(append([][]byte{}, p...), p[0])) {
		t.Fatal("acepta una prueba cortada o alargada")
	}
	mala := append([][]byte{}, p...)
	mala[0] = append([]byte{}, mala[0]...)
	mala[0][0] ^= 1
	if Consistente(13, 40, ra, rb, mala) {
		t.Fatal("acepta un nodo cambiado")
	}
	if Consistente(14, 40, ra, rb, p) || Consistente(41, 40, ra, rb, p) || Consistente(-1, 40, ra, rb, p) {
		t.Fatal("acepta un tamaño que no es el de la prueba")
	}
	if Consistente(5, 5, ra, rb, nil) {
		t.Fatal("mismo tamaño con otra raíz")
	}
}

// Un registro del tamaño del público hoy (59 entradas): todo prefijo es consistente con el entero.
func TestConsistenciaTodosLosPrefijos59(t *testing.T) {
	l := lineasPrueba(59)
	for m := 1; m < 59; m++ {
		if !Consistente(int64(m), 59, RaizDe(l[:m]), RaizDe(l), PruebaConsistencia(l, m)) {
			t.Fatalf("m=%d", m)
		}
	}
}

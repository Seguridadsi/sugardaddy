// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"encoding/hex"
	"fmt"
	"strings"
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

// Vectores de RFC 6962 (los de certificate-transparency, que usan también RFC 9162): hojas
// "", 00, 10, 2021, 3031, 40414243, 5051525354555657 y 606162636465666768696a6b6c6d6e6f.
// Raíces y pruebas calculadas aparte con una implementación independiente.
func vectoresRFC() ([]string, []string) {
	var l []string
	for _, h := range []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"} {
		b, _ := hex.DecodeString(h)
		l = append(l, string(b))
	}
	return l, []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
}

func TestConsistenciaVectoresRFC6962(t *testing.T) {
	l, raices := vectoresRFC()
	for n, r := range raices {
		if got := hex.EncodeToString(RaizDe(l[:n+1])); got != r {
			t.Fatalf("raíz de %d hojas: %s", n+1, got)
		}
	}
	pruebas := []struct {
		m, n int
		ruta []string
	}{
		{1, 1, nil},
		{1, 8, []string{"96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7", "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e", "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"}},
		{6, 8, []string{"0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a", "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0", "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"}},
		{2, 5, []string{"5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e", "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"}},
	}
	for _, p := range pruebas {
		vieja := CabezaRegistro{Tamano: int64(p.m), Raiz: raices[p.m-1]}
		nueva := CabezaRegistro{Tamano: int64(p.n), Raiz: raices[p.n-1]}
		if m := ConsistenciaIncoherente(vieja, nueva, p.ruta); m != "" {
			t.Fatalf("%d→%d: %s", p.m, p.n, m)
		}
		// El generador da exactamente la prueba del vector.
		for i, h := range PruebaConsistencia(l[:p.n], p.m) {
			if hex.EncodeToString(h) != p.ruta[i] {
				t.Fatalf("%d→%d: el generador difiere en el nodo %d", p.m, p.n, i)
			}
		}
	}
}

// Un registro que crece reescribiendo la historia lo ve coherencia.go aunque el tamaño no baje.
func TestCoherenciaVeRegistroQueCreceReescrito(t *testing.T) {
	_, raices := vectoresRFC()
	vieja := CabezaRegistro{Tamano: 6, Raiz: raices[5]}
	nueva := CabezaRegistro{Tamano: 8, Raiz: raices[7]}
	ruta := []string{"0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a", "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0", "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"}
	if m := ConsistenciaIncoherente(vieja, nueva, ruta); m != "" {
		t.Fatalf("el bueno: %s", m)
	}
	reescrita := CabezaRegistro{Tamano: 6, Raiz: strings.Repeat("ab", 32)}
	if m := ConsistenciaIncoherente(reescrita, nueva, ruta); !strings.Contains(m, "rewritten") {
		t.Fatalf("historia reescrita: %q", m)
	}
	if m := ConsistenciaIncoherente(vieja, nueva, ruta[:2]); !strings.Contains(m, "rewritten") {
		t.Fatalf("prueba cortada: %q", m)
	}
	if m := ConsistenciaIncoherente(vieja, nueva, []string{"zz"}); !strings.Contains(m, "malformed") {
		t.Fatalf("prueba mal formada: %q", m)
	}
}

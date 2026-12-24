// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// Prueba de consistencia entre dos tamaños del registro de transparencia (RFC 6962 §2.1.2,
// verificación según RFC 9162 §2.1.4.2). Dice que la cabeza vieja (m entradas) es un prefijo de
// la nueva (n entradas): el registro solo ha crecido, sin reescribir nada. Es lo que falta a
// coherencia.go, que solo ve «mismo tamaño con otra raíz» y «el tamaño encoge».
//
// El nodo no la usa todavía: pide que quien publica el registro sirva una prueba por pareja de
// tamaños (docs/diseno/transparencia-consistencia.md). Aquí están la comprobación y el
// generador, con pruebas, para cuando se publique.

import (
	"bytes"
	"math/bits"
)

// Consistente comprueba que una prueba une la raíz vieja (primero entradas) con la nueva
// (segundo entradas).
func Consistente(primero, segundo int64, raizPrimero, raizSegundo []byte, prueba [][]byte) bool {
	switch {
	case primero < 0 || primero > segundo:
		return false
	case primero == segundo:
		return len(prueba) == 0 && bytes.Equal(raizPrimero, raizSegundo)
	case primero == 0:
		// El registro vacío es prefijo de cualquiera: no hay nada que probar.
		return len(prueba) == 0
	}
	if len(prueba) == 0 || len(prueba) > maxRuta {
		return false
	}
	if primero&(primero-1) == 0 { // potencia de dos: la raíz vieja es un nodo del árbol nuevo
		prueba = append([][]byte{raizPrimero}, prueba...)
	}
	fn, sn := primero-1, segundo-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := prueba[0], prueba[0]
	for _, c := range prueba[1:] {
		if sn == 0 {
			return false
		}
		if fn&1 == 1 || fn == sn {
			fr = nodoMerkle(c, fr)
			sr = nodoMerkle(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = nodoMerkle(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && bytes.Equal(fr, raizPrimero) && bytes.Equal(sr, raizSegundo)
}

// PruebaConsistencia genera la prueba entre los primeros m y los n de las líneas (RFC 6962
// SUBPROOF). La hace quien publica el registro; aquí sirve a las pruebas. nil si m no cabe.
func PruebaConsistencia(lineas []string, m int) [][]byte {
	n := len(lineas)
	if m < 0 || m > n {
		return nil
	}
	if m == 0 || m == n {
		return [][]byte{}
	}
	hojas := make([][]byte, n)
	for i, l := range lineas {
		hojas[i] = hojaDe(l)
	}
	return subprueba(m, hojas, true)
}

func subprueba(m int, h [][]byte, completo bool) [][]byte {
	n := len(h)
	if m == n {
		if completo {
			return [][]byte{}
		}
		return [][]byte{raizHojas(h)}
	}
	k := 1 << (bits.Len(uint(n-1)) - 1) // mayor potencia de dos menor que n
	if m <= k {
		return append(subprueba(m, h[:k], completo), raizHojas(h[k:]))
	}
	return append(subprueba(m-k, h[k:], false), raizHojas(h[:k]))
}

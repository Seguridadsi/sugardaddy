// SPDX-License-Identifier: AGPL-3.0-only

package main

// Pieza COPIADA tal cual en cada trampa web que guarda los nombres de las
// cabeceras (paquetes/contrato/src/copias-identicas.spec.ts lo comprueba): un
// arreglo aquí va a todas.
//
// Algunos frameworks de ataque llevados por agentes de IA se delatan por el
// NOMBRE de una cabecera que solo mandan ellos (X-ARTX-KEY de ARTEX,
// X-Implant-Token de CyberStrikeAI, X-Xalgorix-Origin-Calibration…; ver
// docs/diseno/agentes-ataque-threatdefence.md). La trampa guarda en el evento
// la lista de nombres, nunca los valores: un valor puede llevar un secreto de
// quien sea y no hace falta para reconocer a nadie. La consola la lee como
// texto del atacante (apps/consola/src/lib/quien-es-agentes.ts).

import (
	"sort"
	"strings"
)

const (
	// maxNombresCabecera: cuántos nombres se guardan como mucho. Una petición
	// normal lleva menos de 20; más, ya es ruido de quien quiere llenar el
	// registro.
	maxNombresCabecera = 40
	// maxBytesCabeceras: tope de la lista entera, comas incluidas.
	maxBytesCabeceras = 1024
	// maxNombreCabecera: tope de un nombre; uno más largo se recorta.
	maxNombreCabecera = 64
)

// nombresCabeceras devuelve los nombres de las cabeceras de una petición en
// minúsculas, sin repetir, en orden alfabético y separados por comas, con los
// topes de arriba. Vale para http.Header y para el mapa de una trampa que lee
// HTTP a mano: solo mira las claves. Un nombre con caracteres que no son de
// token HTTP se descarta (ni net/http ni nuestras lecturas los dejan pasar,
// pero el registro no depende de eso).
func nombresCabeceras[M ~map[string]V, V any](h M) string {
	vistos := make(map[string]bool, len(h))
	nombres := make([]string, 0, len(h))
	for k := range h {
		n := strings.ToLower(k)
		if len(n) > maxNombreCabecera {
			n = n[:maxNombreCabecera]
		}
		if n == "" || !esNombreCabecera(n) || vistos[n] {
			continue
		}
		vistos[n] = true
		nombres = append(nombres, n)
	}
	sort.Strings(nombres)
	var b strings.Builder
	for i, n := range nombres {
		if i == maxNombresCabecera || b.Len()+len(n)+1 > maxBytesCabeceras {
			break
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(n)
	}
	return b.String()
}

// esNombreCabecera: solo caracteres de token HTTP (RFC 9110), ya en minúsculas.
func esNombreCabecera(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

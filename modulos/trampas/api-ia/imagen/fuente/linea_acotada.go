// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"reflect"
	"strings"
	"unicode/utf8"
)

// Tope de una línea del registro (tanda 12, defensa en profundidad). Los
// manejadores ya recortan lo que escribe el atacante, pero un campo que se
// olvide no debe poder dar una línea enorme: el registro la vuelve a acotar
// aquí, al escribir, y la línea sigue siendo UNA línea de JSON (los saltos y
// las secuencias de terminal salen escapados por el codificador).
const (
	maxLineaRegistro = 64 << 10
	maxCampoAcotado  = 1 << 10
)

// costeJSON: bytes que ocupa r escapado en JSON (con SetEscapeHTML(false)).
func costeJSON(r rune, n int) int {
	switch {
	case r == utf8.RuneError && n == 1:
		return 3 // el byte inválido sale como U+FFFD
	case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20 || r == 0x2028 || r == 0x2029:
		return 6
	case r == '<' || r == '>' || r == '&':
		return 6 // json.Marshal los escapa; con SetEscapeHTML(false) sobra, y sobrar no daña
	}
	return n
}

// recortarEscapado devuelve el prefijo más largo de s que, escapado en JSON,
// no pasa de max bytes (en el peor caso: con o sin escape de HTML), sin partir un carácter.
func recortarEscapado(s string, max int) string {
	coste := 0
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		coste += costeJSON(r, n)
		if coste > max {
			return strings.Clone(s[:i])
		}
		i += n
	}
	return s
}

// maxElementosAcotados: lo más que se conserva de una lista de textos.
const maxElementosAcotados = 16

// acotarCampos recorta, en v, cada texto a tope bytes ya escapados: baja por
// las estructuras (también las incrustadas) y por las listas de textos, de las
// que solo conserva los primeros maxElementosAcotados. Devuelve el tamaño
// (sin escapar) de lo que queda.
func acotarCampos(v reflect.Value, tope int) int {
	largo := 0
	switch v.Kind() {
	case reflect.String:
		if !v.CanSet() {
			return v.Len()
		}
		if v.Len() > tope/6 {
			v.SetString(recortarEscapado(v.String(), tope))
		}
		largo = v.Len()
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				largo += acotarCampos(v.Field(i), tope)
			}
		}
	case reflect.Map:
		// Mapas de campos (retencion-ssh): los textos y las listas de textos.
		if v.Type().Key().Kind() != reflect.String {
			return 0
		}
		for _, k := range v.MapKeys() {
			val := v.MapIndex(k)
			if val.Kind() == reflect.Interface {
				val = val.Elem()
			}
			switch {
			case val.Kind() == reflect.String:
				if val.Len() > tope/6 {
					val = reflect.ValueOf(recortarEscapado(val.String(), tope))
					v.SetMapIndex(k, val)
				}
				largo += val.Len()
			case val.Kind() == reflect.Slice && val.Type().Elem().Kind() == reflect.String:
				c := reflect.New(val.Type()).Elem()
				c.Set(val)
				largo += acotarCampos(c, tope)
				v.SetMapIndex(k, c)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() != reflect.String || !v.CanSet() {
			return 0
		}
		if v.Len() > maxElementosAcotados {
			v.Set(v.Slice(0, maxElementosAcotados))
		}
		for i := 0; i < v.Len(); i++ {
			largo += acotarCampos(v.Index(i), tope)
		}
	}
	return largo
}

// acotarEvento recorta cada campo de texto del evento a maxCampoAcotado bytes
// ya escapados y, si el conjunto sigue siendo largo, a la octava parte.
func acotarEvento(e any) {
	for _, tope := range []int{maxCampoAcotado, maxCampoAcotado / 8} {
		if acotarCampos(reflect.ValueOf(e).Elem(), tope)*6 < maxLineaRegistro {
			return
		}
	}
}

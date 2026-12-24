// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Lectura acotada de lo que el atacante manda en JSON.
//
// Lo que es suyo y puede tener cualquier forma (tools, messages, input,
// prompt, files, adapters) NO se decodifica en any: un objeto vacío "{}" de 3
// bytes cuesta en el montón un mapa y una interfaz (unos 64 bytes), así que un
// cuerpo de 255 KB lleno de ellos ocupaba de 5 a 8 MB, y 16 a la vez tumbaban
// por OOM el contenedor de 64 MB. Esos campos llegan como json.RawMessage
// (una copia de sus bytes, nunca más que el cuerpo) y de ahí se sacan solo las
// cadenas que interesan, recorriendo los bytes sin construir nada más: lo que
// se guarda nunca pasa del tamaño del cuerpo, mande la forma que mande.
//
// json.Unmarshal ya ha validado el cuerpo entero antes de rellenar ningún
// campo, así que lo que llega aquí es JSON bien formado; aun así, cada bucle
// avanza siempre o se para, y nada es recursivo (un anidamiento enorme no
// agota la pila).

// blancos salta los espacios JSON desde i.
func blancos(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// finCadena: b[i] es una comilla; devuelve el índice tras la que la cierra.
func finCadena(b []byte, i int) int {
	for j := i + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(b)
}

// saltarValor devuelve el índice tras el valor que empieza en b[i] (sin
// blancos delante). Sin recursión: cuenta la profundidad.
func saltarValor(b []byte, i int) int {
	if i >= len(b) {
		return i
	}
	switch b[i] {
	case '"':
		return finCadena(b, i)
	case '{', '[':
		prof := 0
		for i < len(b) {
			switch b[i] {
			case '"':
				i = finCadena(b, i)
				continue
			case '{', '[':
				prof++
			case '}', ']':
				if prof--; prof == 0 {
					return i + 1
				}
			}
			i++
		}
		return len(b)
	}
	// Número, true, false o null: hasta el siguiente separador.
	for i < len(b) {
		switch b[i] {
		case ',', '}', ']', ':', ' ', '\t', '\n', '\r':
			return i
		}
		i++
	}
	return i
}

// elementos recorre una lista JSON y llama a f (si no es nil) con cada
// elemento en bruto. Si raw no es una lista, no hace nada. Devuelve cuántos
// elementos tiene, sin reservar memoria por ellos.
func elementos(raw []byte, f func(elem []byte)) int {
	i := blancos(raw, 0)
	if i >= len(raw) || raw[i] != '[' {
		return 0
	}
	n := 0
	for i = blancos(raw, i+1); i < len(raw) && raw[i] != ']'; {
		j := saltarValor(raw, i)
		if j <= i {
			break
		}
		n++
		if f != nil {
			f(raw[i:j])
		}
		if i = blancos(raw, j); i < len(raw) && raw[i] == ',' {
			i = blancos(raw, i+1)
		}
	}
	return n
}

// campos recorre un objeto JSON y llama a f con cada clave (en bruto, con
// sus comillas) y su valor en bruto, mientras f devuelva true. Si raw no es un
// objeto, no hace nada.
func campos(raw []byte, f func(clave, valor []byte) bool) {
	i := blancos(raw, 0)
	if i >= len(raw) || raw[i] != '{' {
		return
	}
	for i = blancos(raw, i+1); i < len(raw) && raw[i] == '"'; {
		k := finCadena(raw, i)
		clave := raw[i:k]
		if i = blancos(raw, k); i >= len(raw) || raw[i] != ':' {
			return
		}
		i = blancos(raw, i+1)
		j := saltarValor(raw, i)
		if j <= i || !f(clave, raw[i:j]) {
			return
		}
		if i = blancos(raw, j); i < len(raw) && raw[i] == ',' {
			i = blancos(raw, i+1)
		}
	}
}

// cadena devuelve el texto de una cadena JSON en bruto (con sus comillas), o
// false si el valor no es una cadena. Nunca ocupa más que los bytes de entrada.
func cadena(raw []byte) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	c := raw[1 : len(raw)-1]
	if bytes.IndexByte(c, '\\') < 0 {
		return string(c), true
	}
	return desescapar(c), true
}

// claveEs dice si una clave en bruto es nombre. Como encoding/json con los
// campos de un struct (lo que haría Ollama), sin distinguir mayúsculas. Sin
// escapes, compara los bytes sin reservar nada.
func claveEs(raw []byte, nombre string) bool {
	if len(raw) < 2 {
		return false
	}
	c := raw[1 : len(raw)-1]
	if bytes.IndexByte(c, '\\') < 0 {
		return bytes.EqualFold(c, []byte(nombre))
	}
	return strings.EqualFold(desescapar(c), nombre)
}

// desescapar deshace los escapes de JSON (\" \\ \/ \b \f \n \r \t \uXXXX,
// con pares sustitutos). Un sustituto suelto queda como U+FFFD, como en
// encoding/json; los bytes que no son UTF-8 se dejan tal cual (el registro los
// escapa al escribir). El resultado nunca es más largo que la entrada.
func desescapar(c []byte) string {
	var sb strings.Builder
	sb.Grow(len(c))
	for i := 0; i < len(c); i++ {
		if c[i] != '\\' || i+1 >= len(c) {
			sb.WriteByte(c[i])
			continue
		}
		i++
		switch c[i] {
		case 'b':
			sb.WriteByte('\b')
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'u':
			r, ok := hex4(c[i+1:])
			if !ok {
				sb.WriteString(`\u`)
				continue
			}
			i += 4
			if utf16.IsSurrogate(r) {
				// ¿Le sigue la otra mitad del par (\uXXXX)?
				if i+2 < len(c) && c[i+1] == '\\' && c[i+2] == 'u' {
					if r2, ok := hex4(c[i+3:]); ok {
						if d := utf16.DecodeRune(r, r2); d != utf8.RuneError {
							sb.WriteRune(d)
							i += 6
							continue
						}
					}
				}
				r = utf8.RuneError
			}
			sb.WriteRune(r)
		default: // " \ /
			sb.WriteByte(c[i])
		}
	}
	return sb.String()
}

// hex4 lee cuatro cifras hexadecimales.
func hex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range b[:4] {
		switch {
		case '0' <= c && c <= '9':
			c -= '0'
		case 'a' <= c && c <= 'f':
			c = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			c = c - 'A' + 10
		default:
			return 0, false
		}
		r = r*16 + rune(c)
	}
	return r, true
}

// --- lo que se saca de cada campo --------------------------------------------

// textoEntrada saca el texto de un "prompt" o "input": una cadena o una lista
// de cadenas (lo demás no cuenta), unidas por saltos de línea.
func textoEntrada(raw json.RawMessage) string {
	t, _, _ := entradas(raw, 0)
	return t
}

// entradas saca las cadenas de un "input" (una o una lista): todas unidas
// (para el registro y la huella), cuántas son y las primeras max (para
// responder un vector por cada una). Nada de esto pasa del tamaño del cuerpo.
func entradas(raw json.RawMessage, max int) (texto string, n int, primeras []string) {
	if s, ok := cadena(raw); ok {
		if max > 0 {
			primeras = []string{s}
		}
		return s, 1, primeras
	}
	var sb strings.Builder
	elementos(raw, func(e []byte) {
		s, ok := cadena(e)
		if !ok {
			return
		}
		if n > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(s)
		if n < max {
			primeras = append(primeras, s)
		}
		n++
	})
	return sb.String(), n, primeras
}

// textoContenido saca el texto del "content" de un mensaje: una cadena (Ollama
// y OpenAI) o una lista de partes [{"type":"text","text":"..."}] (OpenAI).
func textoContenido(raw []byte) string {
	if s, ok := cadena(raw); ok {
		return s
	}
	var sb strings.Builder
	elementos(raw, func(parte []byte) {
		campos(parte, func(k, v []byte) bool {
			if !bytes.Equal(k, []byte(`"text"`)) {
				return true
			}
			if t, ok := cadena(v); ok {
				if sb.Len() > 0 {
					sb.WriteByte('\n')
				}
				sb.WriteString(t)
			}
			return false
		})
	})
	return sb.String()
}

// textoMensajes junta el contenido de los mensajes de chat (la lista
// "messages" en bruto) y saca la instrucción de sistema (la primera, o la que
// venga aparte). Devuelve también cuántos mensajes hay.
func textoMensajes(raw json.RawMessage, sistema string) (prompt, sys string, n int) {
	var sb strings.Builder
	sys = sistema
	n = elementos(raw, func(e []byte) {
		var rol string
		var contenido []byte
		// Como encoding/json: si una clave se repite, vale la última.
		campos(e, func(k, v []byte) bool {
			switch {
			case claveEs(k, "role"):
				rol, _ = cadena(v)
			case claveEs(k, "content"):
				contenido = v
			}
			return true
		})
		t := textoContenido(contenido)
		if (rol == "system" || rol == "developer") && sys == "" {
			sys = t
			return
		}
		if t == "" {
			return // un mensaje sin texto (una imagen, un número) no añade líneas vacías
		}
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(t)
	})
	return sb.String(), sys, n
}

// paresTexto recorre un objeto de nombre → digest (los "files" y "adapters"
// de /api/create) y llama a f con cada clave y su valor si es una cadena ("" si
// no lo es). Sin reservar nada por las entradas que no son cadenas.
func paresTexto(raw json.RawMessage, f func(clave, valor string)) {
	campos(raw, func(k, v []byte) bool {
		clave, _ := cadena(k)
		valor, _ := cadena(v)
		f(clave, valor)
		return true
	})
}

// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
)

// Respuestas plantilla y utilidades. Nada de esto llama a un modelo ni sale a
// la red: son textos genéricos, deterministas a partir de la huella del prompt,
// para que la conversación parezca coherente sin reenviar a ningún LLM.

// primero devuelve la primera cadena no vacía.
func primero(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// Frases genéricas de asistente, en español y en inglés (según el prompt). No
// prometen nada ni imitan a ningún producto; sirven para que un cliente que
// lea la respuesta vea algo plausible antes de darse cuenta de que es un cebo.
var respuestasES = []string{
	"Claro, puedo ayudarte con eso. ¿Podrías darme algún detalle más sobre lo que necesitas?",
	"De acuerdo. Aquí tienes un resumen de los pasos principales a seguir para abordar la tarea.",
	"Buena pregunta. En términos generales, conviene dividir el problema en partes más pequeñas y resolver cada una por separado.",
	"Entendido. Antes de continuar, asegúrate de haber hecho una copia de seguridad de los datos importantes.",
	"Por supuesto. Hay varias formas de plantearlo; la más sencilla suele ser la que mejor se mantiene a largo plazo.",
	"Gracias por los detalles. Lo que describes se puede resolver con una configuración estándar y unas pocas comprobaciones.",
}

var respuestasEN = []string{
	"Sure, I can help with that. Could you share a few more details about what you need?",
	"Of course. Here is a short overview of the main steps you would usually follow for this kind of task.",
	"Good question. In general, it helps to split the problem into smaller parts and solve each one separately.",
	"Understood. Before going further, make sure you have a backup of any important data.",
	"There are several ways to approach this; the simplest one is usually the easiest to maintain over time.",
	"Thanks for the details. What you describe can normally be solved with a standard setup and a few checks.",
}

// pareceEspanol: una pista barata del idioma del prompt.
func pareceEspanol(t string) bool {
	if strings.ContainsAny(t, "ñÑ¿¡áéíóú") {
		return true
	}
	l := " " + strings.ToLower(prefijo(t, 2048)) + " "
	n := 0
	for _, w := range []string{" que ", " de ", " la ", " el ", " los ", " para ", " una ", " por ", " con ", " es "} {
		if strings.Contains(l, w) {
			n++
		}
	}
	return n >= 2
}

// respuestaFalsa elige una respuesta de forma determinista por la huella.
func respuestaFalsa(prompt, hash string) string {
	var i int
	if b, err := hex.DecodeString(prefijo(hash, 2)); err == nil && len(b) == 1 {
		i = int(b[0])
	}
	if pareceEspanol(prompt) {
		return respuestasES[i%len(respuestasES)]
	}
	return respuestasEN[i%len(respuestasEN)]
}

// trocear parte un texto en trozos para el streaming, por palabras.
func trocear(s string) []string {
	campos := strings.Fields(s)
	if len(campos) == 0 {
		return []string{s}
	}
	trozos := make([]string, 0, len(campos))
	for i, c := range campos {
		if i == 0 {
			trozos = append(trozos, c)
		} else {
			trozos = append(trozos, " "+c)
		}
	}
	return trozos
}

// metricas: los contadores y duraciones que Ollama añade al final de una
// generación (en su orden), coherentes con la longitud del prompt y de la
// respuesta y con si la máquina fingida tiene GPU. Devuelve también los
// tokens de entrada y de salida.
func (s *servidor) metricas(promptBytes, trozos int) (m obj, entrada, salida int) {
	salida = trozos*4/3 + 1
	if trozos == 0 {
		salida = 0
	}
	entrada = promptBytes/4 + 12
	porToken, porTokenEntrada := 110*time.Millisecond, 9*time.Millisecond
	if s.id.gpu {
		porToken, porTokenEntrada = 22*time.Millisecond, 600*time.Microsecond
	}
	carga := 18*time.Millisecond + time.Duration(promptBytes%7)*time.Millisecond
	evalD := time.Duration(salida) * porToken
	entradaD := time.Duration(entrada) * porTokenEntrada
	m = obj{
		{"total_duration", int64(carga + evalD + entradaD + 3*time.Millisecond)},
		{"load_duration", int64(carga)},
		{"prompt_eval_count", entrada},
		{"prompt_eval_duration", int64(entradaD)},
	}
	if salida > 0 {
		m = append(m, kv{"eval_count", salida}, kv{"eval_duration", int64(evalD)})
	}
	return m, entrada, salida
}

// vectorFalso: un vector de embeddings determinista por la huella, normalizado,
// para que /embed devuelva algo con la forma correcta sin modelo.
func vectorFalso(hash string, n int) []float64 {
	b, _ := hex.DecodeString(hash)
	if len(b) < 8 {
		b = make([]byte, 8)
	}
	semilla := binary.LittleEndian.Uint64(b[:8])
	v := make([]float64, n)
	var suma float64
	for i := range v {
		semilla = semilla*6364136223846793005 + 1442695040888963407
		v[i] = float64(int64(semilla>>11))/float64(1<<53)*2 - 1
		suma += v[i] * v[i]
	}
	if suma > 0 {
		k := 1 / math.Sqrt(suma)
		for i := range v {
			v[i] = math.Round(v[i]*k*1e7) / 1e7
		}
	}
	return v
}

// sospechaTraversal dice si un nombre o digest lleva recorrido de rutas o
// caracteres de control: el patrón de los CVE de Ollama (CVE-2024-37032 y la
// familia de recorrido en pull/push/create/blobs).
func sospechaTraversal(s string) bool {
	if strings.Contains(s, "..") || strings.Contains(s, "%2e%2e") || strings.Contains(s, "%2E%2E") {
		return true
	}
	if strings.ContainsAny(s, "\x00\n\r") {
		return true
	}
	// Una barra inicial o un prefijo de ruta absoluta de Windows.
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") {
		return true
	}
	if len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	return false
}

// Ritmo de una subida a /api/blobs: tras plazoCuerpo de gracia, el cuerpo
// tiene que llegar a ritmoBlob de media, y nunca tarda más de plazoBlob. Un
// ollama create en la red local sube a decenas de MB/s; quien manda un byte de
// vez en cuando para retener la conexión se queda en los 20 s de gracia.
const (
	ritmoBlob = 256 << 10 // bytes por segundo
	plazoBlob = 2 * time.Minute
)

// tragar lee el cuerpo con tope (sin guardarlo) y devuelve cuántos bytes tenía
// y su sha256: así un blob enorme no desborda memoria ni disco, pero queda su
// tamaño y su huella. Lo lee con plazo (ver ritmoBlob): un cuerpo gota a gota
// no retiene la conexión. Devuelve el error que lo cortó, si lo hubo.
func (s *servidor) tragar(w http.ResponseWriter, r *http.Request) (int64, string, error) {
	rc := http.NewResponseController(w)
	inicio := time.Now()
	limite := inicio.Add(plazoBlob)
	plazo := func(leidos int64) time.Time {
		t := inicio.Add(s.plazo + time.Duration(leidos)*time.Second/ritmoBlob)
		if t.After(limite) {
			return limite
		}
		return t
	}
	_ = rc.SetReadDeadline(plazo(0))
	lim := http.MaxBytesReader(w, r.Body, s.cfg.maxBlob)
	h := sha256.New()
	buf := make([]byte, 32<<10)
	var n int64
	for {
		m, err := lim.Read(buf)
		if m > 0 {
			h.Write(buf[:m])
			n += int64(m)
			_ = rc.SetReadDeadline(plazo(n))
		}
		if err == io.EOF {
			_ = rc.SetReadDeadline(time.Time{})
			return n, hex.EncodeToString(h.Sum(nil)), nil
		}
		// Cortado: el plazo se queda (vencido) para que net/http no espere
		// al resto del cuerpo al descartarlo antes de responder.
		if err != nil {
			var mbe *http.MaxBytesError
			switch {
			case errors.As(err, &mbe):
				err = fmt.Errorf("blob larger than %d MB: only counted up to that point", s.cfg.maxBlob>>20)
			case errors.Is(err, os.ErrDeadlineExceeded):
				err = errors.New("blob too slow: cut by the deadline")
			default:
				err = errors.New("blob cut: " + recortar(err.Error(), 128))
			}
			return n, hex.EncodeToString(h.Sum(nil)), err
		}
	}
}

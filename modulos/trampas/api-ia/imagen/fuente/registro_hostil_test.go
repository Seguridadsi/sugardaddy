// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Copia idéntica en todas las trampas con registro propio (herramientas/
// copiar-registro-acotado.sh; paquetes/contrato/src/copias-identicas.spec.ts
// vigila que no divergen). Defensa en profundidad: aunque un manejador olvide
// recortar un campo, el registro nunca escribe una línea enorme ni más de una
// por evento, y cada línea es JSON válido (los saltos de línea y las
// secuencias de terminal del atacante salen escapados).

// llenarHostil pone un texto hostil en cada campo de texto de v (también en
// las estructuras incrustadas y en las listas de textos).
func llenarHostil(v reflect.Value, hostil string) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(hostil)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				llenarHostil(v.Field(i), hostil)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.String && v.CanSet() {
			v.Set(reflect.MakeSlice(v.Type(), 40, 40))
			for i := 0; i < v.Len(); i++ {
				v.Index(i).SetString(hostil)
			}
		}
	}
}

func TestRegistroLineaAcotadaConCamposHostiles(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), "r.jsonl")
	r, err := nuevoRegistrador(ruta, 64<<20, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostil := strings.Repeat("\x1b]0;x\x07\r\n \xff", 1<<9) // ~8 KiB por campo, de ~30 campos de texto
	var e evento
	llenarHostil(reflect.ValueOf(&e).Elem(), hostil)
	e.SrcIP = "203.0.113.9"
	e.EventID = "linea.hostil"
	r.escribir(e)
	f, err := os.Open(ruta)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4<<20), 4<<20)
	n := 0
	for sc.Scan() {
		n++
		if len(sc.Bytes()) > 64<<10 {
			t.Fatalf("línea de %d bytes: sin tope", len(sc.Bytes()))
		}
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("línea no es JSON: %v", err)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("línea demasiado larga: %v", err)
	}
	if n != 1 {
		t.Fatalf("se esperaba 1 línea (el evento no se pierde), hay %d", n)
	}
}

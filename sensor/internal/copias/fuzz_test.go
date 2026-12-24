// SPDX-License-Identifier: AGPL-3.0-only

package copias

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

// FuzzLeerTar: el tar de una copia descifrada (de quien escribe en el almacén, si no hay firma que lo
// pare). Nunca un pánico, y nunca más entradas ni nombres más largos que los topes.
//
//	go test ./internal/copias -run xxx -fuzz FuzzLeerTar -fuzztime 60s
func FuzzLeerTar(f *testing.F) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, n := range []string{"consola.dump", ".env", "ca-nodo/ca.key", "../x", "/abs"} {
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: 5, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("PGDMP"))
	}
	_ = tw.Close()
	f.Add(b.Bytes())
	f.Add(make([]byte, 2048))
	f.Fuzz(func(t *testing.T, datos []byte) {
		contenido, _, _, _ := leerTar(bytes.NewReader(datos))
		if len(contenido) > topeEntradas {
			t.Fatalf("%d entradas", len(contenido))
		}
		for n := range contenido {
			if len(n) > topeNombreTar+1 {
				t.Fatalf("nombre de %d bytes", len(n))
			}
		}
	})
}

// Regresión: un nombre de 1 MiB (un PAX o un GNU largo) repetido miles de veces no puede llenar la
// memoria con las claves del mapa: se corta a la primera.
func TestLeerTarNombreLargoSeCorta(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	_ = tw.WriteHeader(&tar.Header{Name: strings.Repeat("a", 1<<19), Mode: 0o600, Size: 0, Typeflag: tar.TypeReg, Format: tar.FormatPAX})
	_ = tw.Close()
	contenido, _, _, err := leerTar(&b)
	if err != errNombreLargo || len(contenido) != 0 {
		t.Fatalf("err %v, %d ficheros", err, len(contenido))
	}
}

func TestLeerTarTopeDeEntradas(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i := 0; i < topeEntradas+5; i++ {
		_ = tw.WriteHeader(&tar.Header{Name: "f" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676%26)), Typeflag: tar.TypeReg})
	}
	_ = tw.Close()
	if _, _, _, err := leerTar(&b); err != errDemasiadasEntradas {
		t.Fatalf("err %v", err)
	}
}

func TestLeerTarCopiaNormal(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	_ = tw.WriteHeader(&tar.Header{Name: "./consola.dump", Mode: 0o600, Size: 5, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("PGDMP"))
	_ = tw.WriteHeader(&tar.Header{Name: "ca-nodo/", Mode: 0o700, Typeflag: tar.TypeDir})
	_ = tw.Close()
	contenido, ca, dumpMal, err := leerTar(&b)
	if err != nil || !ca || dumpMal || contenido["consola.dump"] != 5 {
		t.Fatalf("%v %v %v %v", contenido, ca, dumpMal, err)
	}
}

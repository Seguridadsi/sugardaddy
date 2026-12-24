// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func escribirAnfitrion(t *testing.T, contenido string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "anfitrion"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "anfitrion", "hechos.json"), []byte(contenido), 0o644); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestHechosDelAnfitrion(t *testing.T) {
	casos := []struct {
		nombre, json string
		quiero       map[string]any
	}{
		{"cifrado y sellado", `{"disco.cifrado":{"valor":true},"disco.tpm":{"valor":true}}`,
			map[string]any{"disco.cifrado": map[string]any{"valor": true}, "disco.tpm": map[string]any{"valor": true}}},
		{"sin TPM, con motivo", `{"disco.cifrado":{"valor":true},"disco.tpm":{"valor":false,"motivo":"tpm.ausente"}}`,
			map[string]any{"disco.cifrado": map[string]any{"valor": true}, "disco.tpm": map[string]any{"valor": false, "motivo": "tpm.ausente"}}},
		{"claves de fuera y valores que no son booleanos, fuera",
			`{"motor.aislamiento":{"valor":true},"disco.cifrado":{"valor":"si"},"disco.tpm":{"valor":false,"motivo":"<b>hola</b>"}}`,
			map[string]any{"disco.tpm": map[string]any{"valor": false}}},
		{"sin valor, fuera", `{"disco.cifrado":{"motivo":"x"}}`, map[string]any{}},
		{"JSON roto", `{"disco.cifrado":`, nil},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := hechosDelAnfitrion(escribirAnfitrion(t, c.json)); !reflect.DeepEqual(got, c.quiero) {
				t.Fatalf("hechosDelAnfitrion = %#v, quiero %#v", got, c.quiero)
			}
		})
	}
}

func TestHechosDelAnfitrionSinFicheroOGrande(t *testing.T) {
	if h := hechosDelAnfitrion(t.TempDir()); h != nil {
		t.Fatalf("sin fichero: %#v", h)
	}
	grande := `{"disco.cifrado":{"valor":true,"motivo":"` + strings.Repeat("a", topeAnfitrion) + `"}}`
	if h := hechosDelAnfitrion(escribirAnfitrion(t, grande)); h != nil {
		t.Fatalf("fichero de más de %d bytes: %#v", topeAnfitrion, h)
	}
}

func TestHechosDelAnfitrionVariosFicheros(t *testing.T) {
	d := escribirAnfitrion(t, `{"disco.cifrado":{"valor":true},"disco.tpm":{"valor":true}}`)
	escribir := func(nombre, contenido string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(d, "anfitrion", nombre), []byte(contenido), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	escribir("aide.json", `{"integridad.aide":{"valor":false,"motivo":"aide.cambios"},"disco.tpm":{"valor":false}}`)
	escribir("roto.json", `{`)
	escribir("otro.txt", `{"integridad.aide":{"valor":true}}`)
	if err := os.Mkdir(filepath.Join(d, "anfitrion", "dir.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	quiero := map[string]any{
		"disco.cifrado": map[string]any{"valor": true},
		// aide.json va antes que hechos.json: gana el primero que la dice.
		"disco.tpm":       map[string]any{"valor": false},
		"integridad.aide": map[string]any{"valor": false, "motivo": "aide.cambios"},
	}
	if got := hechosDelAnfitrion(d); !reflect.DeepEqual(got, quiero) {
		t.Fatalf("hechosDelAnfitrion = %#v, quiero %#v", got, quiero)
	}
}

func TestHechosDelAnfitrionSoloAide(t *testing.T) {
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "anfitrion"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "anfitrion", "aide.json"), []byte(`{"integridad.aide":{"valor":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	quiero := map[string]any{"integridad.aide": map[string]any{"valor": true}}
	if got := hechosDelAnfitrion(d); !reflect.DeepEqual(got, quiero) {
		t.Fatalf("hechosDelAnfitrion = %#v, quiero %#v", got, quiero)
	}
}

func TestHechosDelAnfitrionReloj(t *testing.T) {
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "anfitrion"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "anfitrion", "reloj.json"), []byte(`{"reloj.sincronizado":{"valor":false,"motivo":"reloj.desfase"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	quiero := map[string]any{"reloj.sincronizado": map[string]any{"valor": false, "motivo": "reloj.desfase"}}
	if got := hechosDelAnfitrion(d); !reflect.DeepEqual(got, quiero) {
		t.Fatalf("hechosDelAnfitrion = %#v, quiero %#v", got, quiero)
	}
}

// Un «sin cambios» de AIDE que lleva días sin renovarse ya no vale: la comprobación diaria
// reescribe el fichero cada vez, así que uno viejo es que ya no se comprueba.
func TestHechosDelAnfitrionAideCaducado(t *testing.T) {
	d := escribirAnfitrion(t, `{"disco.cifrado":{"valor":true}}`)
	aide := filepath.Join(d, "anfitrion", "aide.json")
	if err := os.WriteFile(aide, []byte(`{"integridad.aide":{"valor":true}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if h := hechosDelAnfitrion(d); !reflect.DeepEqual(h["integridad.aide"], map[string]any{"valor": true}) {
		t.Fatalf("%v", h)
	}
	viejo := time.Now().Add(-5 * 24 * time.Hour)
	if err := os.Chtimes(aide, viejo, viejo); err != nil {
		t.Fatal(err)
	}
	h := hechosDelAnfitrion(d)
	if !reflect.DeepEqual(h["integridad.aide"], map[string]any{"valor": false, "motivo": "aide.sin-comprobar"}) {
		t.Fatalf("%v", h)
	}
	// Lo demás no caduca, y un «con cambios» viejo sigue diciendo su motivo.
	if !reflect.DeepEqual(h["disco.cifrado"], map[string]any{"valor": true}) {
		t.Fatalf("%v", h)
	}
	if err := os.WriteFile(aide, []byte(`{"integridad.aide":{"valor":false,"motivo":"aide.cambios"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(aide, viejo, viejo)
	if h := hechosDelAnfitrion(d); !reflect.DeepEqual(h["integridad.aide"], map[string]any{"valor": false, "motivo": "aide.cambios"}) {
		t.Fatalf("%v", h)
	}
}

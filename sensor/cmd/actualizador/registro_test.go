// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// C64 (auditoría 2026-11-27): REGISTRO_EXIGIR=1 en el .env de la carpeta del nodo, que es donde
// lo pone el diseño, frena igual que en el entorno del proceso. Sin ella, Cloud exige y
// Community no (aud. 26-nov ZT-8); un 0 en el .env lo quita.
func TestExigirRegistroDelEnv(t *testing.T) {
	t.Setenv("REGISTRO_EXIGIR", "")
	dir := t.TempDir()
	c := configDeAuxiliar{local: dir}
	if c.exigirRegistro("community") {
		t.Fatal("Community sin .env no exige")
	}
	if !c.exigirRegistro("cloud") {
		t.Fatal("Cloud sin .env exige")
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("EDICION=community\nREGISTRO_EXIGIR=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !c.exigirRegistro("community") {
		t.Fatal("REGISTRO_EXIGIR=1 en el .env no se exige")
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("REGISTRO_EXIGIR=0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.exigirRegistro("cloud") {
		t.Fatal("REGISTRO_EXIGIR=0 en el .env quita lo de Cloud")
	}
	t.Setenv("REGISTRO_EXIGIR", "1")
	if !c.exigirRegistro("cloud") {
		t.Fatal("el entorno del proceso también cuenta")
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package discos

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Volver a montar un disco (cada reinicio de la máquina) no le quita el setgid a la carpeta
// de registros, que ya es del sensor: sin CAP_FSETID, el kernel lo quita sin dar error si
// el grupo de la carpeta no es de quien la cambia. herramientas/probar-montajes-root.sh.
func TestEntregarRegistrosConSetgid(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("hace falta root (se prueba en Docker)")
	}
	base := t.TempDir()
	reg := filepath.Join(base, "t1", "registros")
	if err := os.MkdirAll(reg, 0o755); err != nil {
		t.Fatal(err)
	}
	raiz, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer raiz.Close()
	for _, vez := range []string{"nuevo", "al volver a montarlo"} {
		if err := entregarRegistros(&carpeta{raiz: raiz}, Montaje{ID: "t1"}); err != nil {
			t.Fatalf("%s: %v", vez, err)
		}
		fi, err := os.Lstat(reg)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if fi.Mode() != os.ModeDir|os.ModeSticky|os.ModeSetgid|0o777 || st.Uid != UIDSensor || st.Gid != UIDSensor {
			t.Errorf("%s: %d:%d %v", vez, st.Uid, st.Gid, fi.Mode())
		}
	}
	// Para que TempDir la pueda limpiar sin CAP_FOWNER.
	_ = os.Lchown(reg, 0, 0)
}

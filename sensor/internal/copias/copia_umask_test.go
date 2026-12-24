// SPDX-License-Identifier: AGPL-3.0-only

package copias

import (
	"archive/tar"
	"bufio"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// copia.sh de verdad, con un docker falso (age deja pasar el tar tras su cabecera):
// lo que escribe (el volcado de la base, la copia de .env, la carpeta de copias) no
// lo lee nadie más que root, aunque la máquina tenga umask 022 (auditoría del
// 2026-11-14, h22).
func TestCopiaNoDejaNadaLegible(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash no está en esta máquina")
	}
	script, err := filepath.Abs("../../../despliegue/nodo/copia.sh")
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	nodo, bin := filepath.Join(base, "nodo"), filepath.Join(base, "bin")
	os.MkdirAll(nodo, 0o755)
	os.MkdirAll(bin, 0o755)
	b, _ := os.ReadFile(script)
	os.WriteFile(filepath.Join(nodo, "copia.sh"), b, 0o755)
	os.WriteFile(filepath.Join(nodo, ".env"), []byte("NODO_ID=n\nPOSTGRES_PASSWORD=x\n"), 0o644)
	os.WriteFile(filepath.Join(nodo, "versiones.env"), []byte("ACTUALIZADOR_IMAGEN=img\n"), 0o644)
	os.WriteFile(filepath.Join(nodo, "clave-copias.pub"), []byte("age1"+strings.Repeat("q", 58)+"\n"), 0o644)
	docker := `#!/usr/bin/env bash
case "$*" in
*"--entrypoint age "*) printf 'age-encryption.org/v1\n'; cat ;;
*"exec -T postgres pg_dump"*) echo volcado ;;
*) exit 1 ;;
esac
`
	os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755)

	cmd := exec.Command("bash", "-c", "umask 022 && exec bash ./copia.sh")
	cmd.Dir = nodo
	cmd.Env = append(os.Environ(), "TMPDIR="+base, "PATH="+bin+":"+os.Getenv("PATH"))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	// Sin clave de firma (el docker falso no la crea) acaba en error, pero la copia sale.
	_ = cmd.Run()
	copias, _ := filepath.Glob(filepath.Join(nodo, "copias", "sugardaddy-*.tar.age"))
	if len(copias) != 1 {
		t.Fatalf("no salió la copia:\n%s", out.String())
	}
	if fi, _ := os.Stat(filepath.Join(nodo, "copias")); fi.Mode().Perm() != 0o700 {
		t.Fatalf("copias/ con %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(copias[0]); fi.Mode().Perm() != 0o600 {
		t.Fatalf("la copia con %v", fi.Mode().Perm())
	}
	f, _ := os.Open(copias[0])
	defer f.Close()
	r := bufio.NewReader(f)
	r.ReadString('\n')
	tr := tar.NewReader(r)
	vistos := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			vistos++
			if h.Mode&0o077 != 0 {
				t.Errorf("%s va con %o dentro de la copia", h.Name, h.Mode)
			}
		}
	}
	if vistos < 4 {
		t.Fatalf("la copia lleva %d ficheros", vistos)
	}
}

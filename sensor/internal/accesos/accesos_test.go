// SPDX-License-Identifier: AGPL-3.0-only

package accesos

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Las de acceso_cebo_test.go de las trampas: marcas hechas con marca_nodo.go.
const (
	claveA       = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	marcaDeA     = "866ce4862e18339a96e161c8898b8195" // accesoTmpPrueba
	otraMarcaDeA = "53c5fa2701c6c6388877a2bcf6fe6aaf" // accesoEngkPrueba
	claveB       = "abababababababababababababababababababababababababababababababab"
)

func preguntar(t *testing.T, ruta, m string) string {
	t.Helper()
	c, err := net.DialTimeout("unix", ruta, time.Second)
	if err != nil {
		t.Fatalf("conectar: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, m+"\n"); err != nil {
		t.Fatal(err)
	}
	r, _ := io.ReadAll(c)
	return string(r)
}

// dirCorta: los sockets Unix tienen un tope de ~104 bytes de ruta, y t.TempDir() en
// macOS se pasa.
func dirCorta(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "sda")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestContestaSoloConSusClaves(t *testing.T) {
	dirA, dirB := dirCorta(t), dirCorta(t)
	s := Nuevo(nil)
	defer s.Cerrar()
	// Dos trampas de destino: cada una con las claves que le tocan.
	s.Poner(map[string]Trampa{"a": {Dir: dirA, Claves: claveA}, "b": {Dir: dirB, Claves: claveB}})
	ra, rb := filepath.Join(dirA, Socket), filepath.Join(dirB, Socket)
	if fi, err := os.Stat(ra); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket %v %v", fi, err)
	}
	if r := preguntar(t, ra, marcaDeA); r != "1" {
		t.Fatalf("marca buena en a: %q", r)
	}
	if r := preguntar(t, ra, otraMarcaDeA); r != "1" {
		t.Fatalf("otra marca buena en a: %q", r)
	}
	// La marca de una clave no vale en la trampa que no la tiene.
	if r := preguntar(t, rb, marcaDeA); r != "0" {
		t.Fatalf("marca de a en b: %q", r)
	}
	for _, m := range []string{"", "x", strings.Repeat("0", 32), strings.ToUpper(marcaDeA), marcaDeA + "0", marcaDeA[:31]} {
		if r := preguntar(t, ra, m); r != "0" {
			t.Fatalf("%q: %q", m, r)
		}
	}
	// Las claves se cambian sin cerrar el socket.
	s.Poner(map[string]Trampa{"a": {Dir: dirA, Claves: claveB + ",x," + claveA}})
	if r := preguntar(t, ra, marcaDeA); r != "1" {
		t.Fatalf("segunda clave: %q", r)
	}
	// La que sale de la lista se cierra y su socket desaparece.
	if _, err := os.Lstat(rb); err == nil {
		t.Fatal("el socket de b sigue")
	}
	// Sin claves no vale nada.
	s.Poner(map[string]Trampa{"a": {Dir: dirA, Claves: ""}})
	if r := preguntar(t, ra, marcaDeA); r != "0" {
		t.Fatalf("sin claves: %q", r)
	}
}

func TestReabreSiDesaparece(t *testing.T) {
	dir := dirCorta(t)
	s := Nuevo(nil)
	defer s.Cerrar()
	s.Poner(map[string]Trampa{"a": {Dir: dir, Claves: claveA}})
	ruta := filepath.Join(dir, Socket)
	_ = os.Remove(ruta)
	s.Poner(map[string]Trampa{"a": {Dir: dir, Claves: claveA}})
	if r := preguntar(t, ruta, marcaDeA); r != "1" {
		t.Fatalf("tras reabrir: %q", r)
	}
}

func TestNoPisaLoQueNoEsSocket(t *testing.T) {
	dir := dirCorta(t)
	ruta := filepath.Join(dir, Socket)
	if err := os.WriteFile(ruta, []byte("de la trampa"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := Nuevo(nil)
	defer s.Cerrar()
	s.Poner(map[string]Trampa{"a": {Dir: dir, Claves: claveA}})
	if b, _ := os.ReadFile(ruta); string(b) != "de la trampa" {
		t.Fatal("ha pisado el fichero")
	}
}

func TestTope(t *testing.T) {
	dir := dirCorta(t)
	var mu sync.Mutex
	var avisos []int
	s := Nuevo(func(trampa string, n int) {
		mu.Lock()
		avisos = append(avisos, n)
		mu.Unlock()
	})
	var reloj atomic.Int64
	reloj.Store(time.Date(2026, 12, 20, 10, 0, 5, 0, time.UTC).UnixNano())
	s.ahora = func() time.Time { return time.Unix(0, reloj.Load()) }
	defer s.Cerrar()
	s.Poner(map[string]Trampa{"a": {Dir: dir, Claves: claveA}})
	ruta := filepath.Join(dir, Socket)
	for i := 0; i < TopePorMinuto; i++ {
		if r := preguntar(t, ruta, marcaDeA); r != "1" {
			t.Fatalf("pregunta %d: %q", i, r)
		}
	}
	// Pasado el tope, «no» aunque sea buena, y un solo aviso en el minuto.
	for i := 0; i < 3; i++ {
		if r := preguntar(t, ruta, marcaDeA); r != "0" {
			t.Fatalf("pasado el tope: %q", r)
		}
	}
	mu.Lock()
	if len(avisos) != 1 || avisos[0] != TopePorMinuto+1 {
		t.Fatalf("avisos %v", avisos)
	}
	mu.Unlock()
	reloj.Add(int64(time.Minute))
	if r := preguntar(t, ruta, marcaDeA); r != "1" {
		t.Fatalf("minuto siguiente: %q", r)
	}
}

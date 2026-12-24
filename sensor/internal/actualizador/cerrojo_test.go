// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// tomarCerrojo hace de instalar.sh: `exec 8> .cerrojo-compose; flock 8`.
func tomarCerrojo(t *testing.T, dir string) func() {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, FicheroCerrojoCompose), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	return func() { f.Close() }
}

func TestCerrojoComposeEsperaAlInstalador(t *testing.T) {
	pausaCerrojo = 20 * time.Millisecond
	dir := t.TempDir()
	soltarInstalador := tomarCerrojo(t, dir)
	go func() { time.Sleep(150 * time.Millisecond); soltarInstalador() }()
	inicio := time.Now()
	soltar, err := CerrojoCompose(context.Background(), dir, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer soltar()
	if time.Since(inicio) < 100*time.Millisecond {
		t.Fatal("did not wait for the installer to release the lock")
	}
}

func TestCerrojoComposeSeRindeSinPisar(t *testing.T) {
	pausaCerrojo = 20 * time.Millisecond
	dir := t.TempDir()
	defer tomarCerrojo(t, dir)()
	if _, err := CerrojoCompose(context.Background(), dir, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "installer") {
		t.Fatalf("it should give up and say why: %v", err)
	}
	ctx, cancelar := context.WithCancel(context.Background())
	cancelar()
	if _, err := CerrojoCompose(ctx, dir, time.Minute); err == nil {
		t.Fatal("a cancelled context should stop the wait")
	}
}

func TestCerrojoComposeSinCarpeta(t *testing.T) {
	soltar, err := CerrojoCompose(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	soltar()
	// Una carpeta que no existe (o de solo lectura): se sigue como antes.
	soltar, err = CerrojoCompose(context.Background(), filepath.Join(t.TempDir(), "no"), 0)
	if err != nil {
		t.Fatal(err)
	}
	soltar()
}

func TestCerrojoComposeNoSigueEnlaces(t *testing.T) {
	dir := t.TempDir()
	fuera := filepath.Join(t.TempDir(), "victima")
	if err := os.Symlink(fuera, filepath.Join(dir, FicheroCerrojoCompose)); err != nil {
		t.Fatal(err)
	}
	soltar, _ := CerrojoCompose(context.Background(), dir, 0)
	soltar()
	if _, err := os.Lstat(fuera); err == nil {
		t.Fatal("it followed a link to create the lock file")
	}
}

// El auxiliar no lanza compose (salvo `config`, que solo lee) mientras el instalador tiene el cerrojo.
func TestComposeDelAuxiliarRespetaElCerrojo(t *testing.T) {
	pausaCerrojo = 20 * time.Millisecond
	dir := t.TempDir()
	a := &Aplicacion{Dir: dir, Modo: ModoNodo, Proyecto: "sugardaddy", Compose: composeFalso(t, dir),
		Log: func(string, ...any) {}, EsperaCerrojo: 100 * time.Millisecond}
	soltar := tomarCerrojo(t, dir)
	if _, err := a.compose(context.Background(), "config", "-q"); err != nil {
		t.Fatalf("config only reads and should not wait: %v", err)
	}
	if _, err := a.compose(context.Background(), "up", "-d", "--no-deps", "--force-recreate", "https"); err == nil {
		t.Fatal("it recreated https while the installer had the lock")
	}
	llamadas, _ := os.ReadFile(filepath.Join(dir, ".llamadas"))
	if strings.Contains(string(llamadas), "force-recreate") {
		t.Fatalf("compose ran under the installer's lock: %s", llamadas)
	}
	soltar()
	if _, err := a.compose(context.Background(), "up", "-d", "--no-deps", "--force-recreate", "https"); err != nil {
		t.Fatal(err)
	}
}

// El actualizador no renombra ni crea contenedores mientras el instalador tiene el cerrojo.
func TestAplicadorRespetaElCerrojo(t *testing.T) {
	pausaCerrojo = 20 * time.Millisecond
	dir := t.TempDir()
	defer tomarCerrojo(t, dir)()
	a := &Aplicador{Cerrojo: dir, Log: func(string, ...any) {}}
	ctx, cancelar := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancelar()
	// Docker es nil: si llegara a tocar un contenedor, la prueba se rompería.
	if err := a.Aplicar(ctx, Release{Servicios: map[string]string{"consola": "r/consola@sha256:2"}}); err == nil {
		t.Fatal("it applied a version while the installer had the lock")
	}
}

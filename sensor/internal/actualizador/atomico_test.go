// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package actualizador

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestEscribirAtomicoDejaElModoPedidoYNingunTemporal(t *testing.T) {
	dir := t.TempDir()
	ruta := filepath.Join(dir, ".env")
	if err := escribirAtomico(ruta, []byte("A=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(ruta)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("modo %v", fi.Mode().Perm())
	}
	if _, err := os.Lstat(ruta + ".tmp"); err == nil {
		t.Fatal("no debería quedar el temporal")
	}
	// Un guion ejecutable conserva el bit aunque el umask lo quite (umask 077 en el actualizador).
	old := umaskPara(0o077)
	defer umaskPara(old)
	guion := filepath.Join(dir, "g.sh")
	if err := escribirAtomico(guion, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(guion); fi.Mode().Perm() != 0o755 {
		t.Fatalf("modo del guion %v", fi.Mode().Perm())
	}
}

// Quien deje un enlace simbólico donde irá el temporal no consigue que se escriba a través de él.
func TestEscribirAtomicoNoSigueUnEnlaceEnElTemporal(t *testing.T) {
	dir := t.TempDir()
	victima := filepath.Join(dir, "victima")
	if err := os.WriteFile(victima, []byte("intacta"), 0o600); err != nil {
		t.Fatal(err)
	}
	ruta := filepath.Join(dir, "versiones.env")
	if err := os.Symlink(victima, ruta+".tmp"); err != nil {
		t.Skip("sin enlaces simbólicos")
	}
	if err := escribirAtomico(ruta, []byte("nuevo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victima); string(b) != "intacta" {
		t.Fatalf("se escribió a través del enlace: %q", b)
	}
	if b, _ := os.ReadFile(ruta); string(b) != "nuevo\n" {
		t.Fatalf("no se escribió el destino: %q", b)
	}
	if fi, _ := os.Lstat(ruta); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("el destino no puede ser el enlace")
	}
}

// Si el renombrado falla (aquí, el destino es una carpeta llena), no se pierde nada ni queda
// el temporal ocupando disco: lo mismo que pasa con el disco lleno a mitad de la escritura.
func TestEscribirAtomicoSiFallaNoDejaTemporalNiTocaLoDeAntes(t *testing.T) {
	dir := t.TempDir()
	ruta := filepath.Join(dir, "destino")
	if err := os.MkdirAll(filepath.Join(ruta, "dentro"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := escribirAtomico(ruta, []byte("x"), 0o644); err == nil {
		t.Fatal("tendría que fallar")
	}
	if _, err := os.Lstat(ruta + ".tmp"); err == nil {
		t.Fatal("el temporal no se ha quitado")
	}
	if _, err := os.Stat(filepath.Join(ruta, "dentro")); err != nil {
		t.Fatal("lo de antes se ha tocado")
	}
	// Y un fichero que ya estaba sigue entero si no se puede escribir el temporal.
	ro := t.TempDir()
	f := filepath.Join(ro, "versiones.env")
	_ = os.WriteFile(f, []byte("SUGARDADDY_VERSION=1.0.0\n"), 0o644)
	_ = os.Chmod(ro, 0o500)
	defer os.Chmod(ro, 0o700)
	if os.Geteuid() != 0 {
		if err := escribirAtomico(f, []byte("roto"), 0o644); err == nil {
			t.Fatal("no debería poder escribir")
		}
		if b, _ := os.ReadFile(f); string(b) != "SUGARDADDY_VERSION=1.0.0\n" {
			t.Fatalf("el fichero viejo cambió: %q", b)
		}
	}
}

// Dos escritores del mismo fichero a la vez no pueden publicar un medio escrito ni fallar el uno
// por culpa del otro: antes compartían el temporal (ruta.tmp), se lo quitaban y el rename dejaba
// puesto el contenido a medias del otro.
func TestEscribirAtomicoConcurrenteNuncaPublicaMediasEscrituras(t *testing.T) {
	dir := t.TempDir()
	ruta := filepath.Join(dir, ".env")
	const tam = 1 << 20
	if err := escribirAtomico(ruta, bytes.Repeat([]byte{'0'}, tam), 0o600); err != nil {
		t.Fatal(err)
	}
	parar := make(chan struct{})
	var mala atomic.Value
	var fallos atomic.Int32
	var lectores sync.WaitGroup
	lectores.Add(1)
	go func() {
		defer lectores.Done()
		for {
			select {
			case <-parar:
				return
			default:
			}
			b, err := os.ReadFile(ruta)
			if err != nil {
				continue
			}
			if len(b) != tam || bytes.Count(b, b[:1]) != tam {
				mala.Store(fmt.Sprintf("leído un fichero a medias: %d bytes", len(b)))
				return
			}
		}
	}()
	var escritores sync.WaitGroup
	for w := 0; w < 8; w++ {
		escritores.Add(1)
		go func(letra byte) {
			defer escritores.Done()
			for i := 0; i < 40; i++ {
				if err := escribirAtomico(ruta, bytes.Repeat([]byte{letra}, tam), 0o600); err != nil {
					fallos.Add(1)
				}
			}
		}(byte('a' + w))
	}
	escritores.Wait()
	close(parar)
	lectores.Wait()
	if m := mala.Load(); m != nil {
		t.Fatal(m)
	}
	if fallos.Load() != 0 {
		t.Fatalf("%d escrituras fallaron por culpa de otra", fallos.Load())
	}
	if restos, _ := filepath.Glob(filepath.Join(dir, ".env.tmp*")); len(restos) != 0 {
		t.Fatalf("temporales sin quitar: %v", restos)
	}
}

// Los restos de una escritura que no acabó (apagón) se quitan en la siguiente; los recientes, que
// pueden ser de otra escritura en marcha, no.
func TestEscribirAtomicoQuitaRestosViejosYNoLosRecientes(t *testing.T) {
	dir := t.TempDir()
	ruta := filepath.Join(dir, "marca.json")
	viejo := ruta + ".tmp-0123456789abcdef"
	reciente := ruta + ".tmp-fedcba9876543210"
	for _, f := range []string{viejo, reciente} {
		if err := os.WriteFile(f, []byte("resto"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	hace := time.Now().Add(-time.Hour)
	if err := os.Chtimes(viejo, hace, hace); err != nil {
		t.Fatal(err)
	}
	if err := escribirAtomico(ruta, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(viejo); err == nil {
		t.Fatal("el resto viejo debía quitarse")
	}
	if _, err := os.Lstat(reciente); err != nil {
		t.Fatal("el reciente puede ser de otra escritura en marcha: no se toca")
	}
}

// Un marca.json que es una tubería (sin escritor: abrirla cuelga), un enlace a un fichero enorme o
// un fichero gigante no cuelga ni llena la memoria: el reloj se queda como estaba.
func TestRelojFiableNoSeCuelgaConFicherosDeEstadoHostiles(t *testing.T) {
	ahora := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	hostil := map[string]func(ruta string) error{
		"tuberia": func(ruta string) error { return syscall.Mkfifo(ruta, 0o600) },
		"enlace":  func(ruta string) error { return os.Symlink("/dev/zero", ruta) },
		"enorme": func(ruta string) error {
			f, err := os.Create(ruta)
			if err != nil {
				return err
			}
			defer f.Close()
			return f.Truncate(10 << 30) // 10 GiB dispersos
		},
	}
	for nombre, crear := range hostil {
		dir := t.TempDir()
		if err := crear(filepath.Join(dir, FicheroMarca)); err != nil {
			t.Fatalf("%s: %v", nombre, err)
		}
		hecho := make(chan time.Time, 1)
		go func() { hecho <- RelojFiable(dir, ahora) }()
		select {
		case r := <-hecho:
			if !r.Equal(ahora) {
				t.Errorf("%s: el reloj debía quedar como estaba, es %v", nombre, r)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: RelojFiable se ha quedado colgado", nombre)
		}
	}
}

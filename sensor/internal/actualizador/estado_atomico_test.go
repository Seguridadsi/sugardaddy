// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package actualizador

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// El estado de acceso.go y remotas.go se escribe con la escritura atómica común:
// no sigue un enlace puesto en el temporal de siempre, queda en 0600 y, con varios
// escritores a la vez, un lector nunca ve un fichero a medias.
func TestEstadoDeAccesoYRemotasEsAtomico(t *testing.T) {
	casos := map[string]struct {
		guardar func(dir string, i int)
		leer    func(dir string) bool
		fichero func(dir string) string
	}{
		"acceso": {
			guardar: func(dir string, i int) {
				(&Acceso{Local: dir}).guardarUltima(listaConsola{Estado: "restringida", Huella: "h", Redes: []string{"10.0.0.1", "10.0.0.2"}})
			},
			leer: func(dir string) bool {
				_, ok := (&Acceso{Local: dir}).leerUltima()
				return ok
			},
			fichero: func(dir string) string { return filepath.Join(dir, FicheroUltima) },
		},
		"remotas": {
			guardar: func(dir string, i int) {
				(&CopiasFuera{Local: dir}).guardarEstado(estadoRemotas{Subidas: map[string]Subida{"a": {}, "b": {}}})
			},
			leer: func(dir string) bool {
				b, err := os.ReadFile(filepath.Join(dir, "copias", FicheroRemotas))
				return err == nil && len(b) > 0 && b[0] == '{' && b[len(b)-1] == '}'
			},
			fichero: func(dir string) string { return filepath.Join(dir, "copias", FicheroRemotas) },
		},
	}
	for nombre, c := range casos {
		t.Run(nombre, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "copias"), 0o700); err != nil {
				t.Fatal(err)
			}
			f := c.fichero(dir)
			// 1) Un enlace en el temporal de siempre no se sigue.
			victima := filepath.Join(dir, "victima")
			if err := os.WriteFile(victima, []byte("intacta"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(victima, f+".tmp"); err != nil {
				t.Skip("sin enlaces simbólicos")
			}
			c.guardar(dir, 0)
			if b, _ := os.ReadFile(victima); string(b) != "intacta" {
				t.Fatalf("se escribió a través del enlace: %q", b)
			}
			if !c.leer(dir) {
				t.Fatal("el estado no se guardó")
			}
			if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o600 {
				t.Fatalf("modo %v", fi.Mode().Perm())
			}
			// 2) Escritores concurrentes y un lector: nunca un fichero a medias.
			parar := make(chan struct{})
			var wg sync.WaitGroup
			for w := 0; w < 4; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < 150; i++ {
						c.guardar(dir, i)
					}
				}()
			}
			malas := make(chan int, 1)
			go func() {
				n := 0
				for {
					select {
					case <-parar:
						malas <- n
						return
					default:
						if !c.leer(dir) {
							n++
						}
					}
				}
			}()
			wg.Wait()
			close(parar)
			if n := <-malas; n > 0 {
				t.Fatalf("el lector vio el fichero a medias %d veces", n)
			}
			// 3) Sin temporales de nombre propio sobrantes.
			restos, _ := filepath.Glob(f + "-*")
			if len(restos) > 0 {
				t.Fatalf("temporales sobrantes: %v", restos)
			}
		})
	}
}

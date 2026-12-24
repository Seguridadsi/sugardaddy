// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
)

// TestMain: la carpeta del sensor de las pruebas existe de verdad, con lo que hay en una
// máquina cuando el sensor pide crear la trampa cache-1 (su configuración y la licencia
// escritas, las carpetas de su disco montado). Es de quien corre las pruebas, que para
// sd-motor es root (duenoCamino).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sd-datos")
	if err != nil {
		panic(err)
	}
	datosPrueba = filepath.Join(dir, "sensor")
	prepararDatosPrueba(datosPrueba)
	c := m.Run()
	os.RemoveAll(dir)
	os.Exit(c)
}

func prepararDatosPrueba(datos string) {
	for _, d := range []string{"registros/cache-1", "config/cache-1", "discos/cache-1/registros",
		"discos/cache-1/escribible-0", "discos/cache-1/imagen-0011223344556677"} {
		if err := os.MkdirAll(filepath.Join(datos, d), 0o755); err != nil {
			panic(err)
		}
	}
	_ = os.Chmod(filepath.Join(datos, "registros/cache-1"), modoRegistros)
	for _, f := range []string{"config/cache-1/0", "licencia.json"} {
		if err := os.WriteFile(filepath.Join(datos, f), []byte("x"), 0o644); err != nil {
			panic(err)
		}
	}
}

// conDueno: las pruebas sin root ven las carpetas como si root fuera otro usuario.
func conDueno(t *testing.T, uid int) {
	t.Helper()
	antes := duenoCamino
	duenoCamino = uid
	t.Cleanup(func() { duenoCamino = antes })
}

// TestCaminoFijo (V31): la regla del camino, sin root. Cada parte es de root (aquí, de
// quien corre la prueba) y, si otros escriben en su carpeta, con bit pegajoso y de root.
func TestCaminoFijo(t *testing.T) {
	datos := filepath.Join(t.TempDir(), "sensor")
	prepararDatosPrueba(datos)
	r := Reglas{Datos: datos}
	rutas := []string{"registros/cache-1", "config/cache-1/0", "licencia.json", "discos/cache-1/escribible-0", "discos/cache-1/registros"}
	for _, p := range rutas {
		if err := r.montable(filepath.Join(datos, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// Un componente del camino que es del sensor (aquí: root es otro usuario) se rechaza.
	t.Run("del sensor", func(t *testing.T) {
		conDueno(t, os.Geteuid()+1)
		for _, p := range rutas {
			if err := r.montable(filepath.Join(datos, p)); err == nil || !strings.Contains(err.Error(), "could be changed by the sensor") {
				t.Errorf("%s: tenía que rechazarse: %v", p, err)
			}
		}
	})
	// Una carpeta del camino en la que otros escriben sin bit pegajoso.
	if err := os.Chmod(filepath.Join(datos, "config"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := r.montable(filepath.Join(datos, "config/cache-1/0")); err == nil {
		t.Error("config de todos sin bit pegajoso tenía que rechazarse")
	}
	// Con el bit pegajoso y lo de dentro de root, sí.
	if err := os.Chmod(filepath.Join(datos, "config"), modoCompartida); err != nil {
		t.Fatal(err)
	}
	if err := r.montable(filepath.Join(datos, "config/cache-1/0")); err != nil {
		t.Errorf("config 1770 con config/cache-1 de root: %v", err)
	}
	// Un fichero con dos nombres (un enlace duro a algo de fuera) no se monta.
	fuera := filepath.Join(t.TempDir(), "secreto")
	if err := os.WriteFile(fuera, []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(fuera, filepath.Join(datos, "config/cache-1/1")); err != nil {
		t.Fatal(err)
	}
	if err := r.montable(filepath.Join(datos, "config/cache-1/1")); err == nil {
		t.Error("un enlace duro tenía que rechazarse")
	}
	// Un enlace simbólico en cualquier parte del camino.
	if err := os.Symlink(filepath.Join(datos, "discos/cache-1"), filepath.Join(datos, "discos/otra")); err != nil {
		t.Fatal(err)
	}
	if err := r.montable(filepath.Join(datos, "discos/otra/escribible-0")); err == nil {
		t.Error("un enlace en el camino tenía que rechazarse")
	}
	// Lo que no existe no se monta: ni la configuración ni el disco de otra trampa.
	for _, p := range []string{"config/cache-1/9", "config/nueva/0", "discos/nueva/registros", "licencia2.json"} {
		if err := r.montable(filepath.Join(datos, p)); err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("%s no existe: tenía que rechazarse: %v", p, err)
		}
	}
	// Salvo la carpeta de registros de una trampa nueva: la crea sd-motor (de todos, pegajosa).
	nueva := filepath.Join(datos, "registros", "nueva")
	if err := r.montable(nueva); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(nueva); err != nil || fi.Mode()&os.ModeSticky == 0 || fi.Mode().Perm() != 0o777 {
		t.Fatalf("registros/nueva: %v %v", fi.Mode(), err)
	}
	// Fuera de la carpeta del sensor, o la propia carpeta.
	for _, p := range []string{datos, filepath.Dir(datos), filepath.Join(datos, "..", "x")} {
		if err := r.montable(p); err == nil {
			t.Errorf("%s: tenía que rechazarse", p)
		}
	}
}

// TestCaminoRegistrosSinCarpeta: sin «registros» (un banco sin -propietario), sd-motor la
// crea al crear la primera trampa; la de la trampa también.
func TestCaminoRegistrosSinCarpeta(t *testing.T) {
	datos := t.TempDir()
	if err := (Reglas{Datos: datos}).montable(filepath.Join(datos, "registros", "t1")); err != nil {
		t.Fatal(err)
	}
	if err := (Reglas{Datos: datos}).montable(filepath.Join(datos, discos.Carpeta, "t1", "registros")); err == nil {
		t.Fatal("el disco no montado no existe: se rechaza")
	}
}

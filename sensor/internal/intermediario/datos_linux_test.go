//go:build linux

package intermediario

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func dueno(t *testing.T, p string) int {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return int(fi.Sys().(*syscall.Stat_t).Uid)
}

// C20 y C11 (auditoría 2026-11-27): PrepararDatos corre como root en sd-motor sobre una
// carpeta del sensor. Un enlace que ponga el sensor («registros» hacia los discos o hacia
// fuera, un estado que apunta fuera) no le da nada; «anfitrion» no se toca.
func TestPrepararDatosNoSigueEnlaces(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("hace falta root para ver los cambios de dueño (se prueba en Docker)")
	}
	const uid = 54321
	base := t.TempDir()
	fuera := filepath.Join(base, "fuera")
	datos := filepath.Join(base, "sensor")
	for _, d := range []string{filepath.Join(fuera, "buzon"), filepath.Join(datos, "discos", "trampa1", "registros"),
		filepath.Join(datos, "estado", "sub"), filepath.Join(datos, "anfitrion"), filepath.Join(datos, "discos", "trampa2")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// registros -> discos, y estado/afuera -> fuera; discos/trampa2/registros -> fuera.
	if err := os.Symlink("discos", filepath.Join(datos, "registros")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fuera, filepath.Join(datos, "estado", "afuera")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fuera, filepath.Join(datos, "discos", "trampa2", "registros")); err != nil {
		t.Fatal(err)
	}
	if err := PrepararDatos(datos, uid); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(datos, "discos"), filepath.Join(datos, "discos", "trampa1"),
		filepath.Join(datos, "anfitrion"), fuera, filepath.Join(fuera, "buzon"), filepath.Join(datos, "discos", "trampa2")} {
		if dueno(t, p) != 0 {
			t.Errorf("%s pasó al sensor", p)
		}
	}
	// Lo que sí es suyo.
	for _, p := range []string{datos, filepath.Join(datos, "estado"), filepath.Join(datos, "estado", "sub"),
		filepath.Join(datos, "discos", "trampa1", "registros")} {
		if dueno(t, p) != uid {
			t.Errorf("%s no pasó al sensor", p)
		}
	}
	// Control: con «registros» como carpeta, sus carpetas de trampa pasan al sensor.
	_ = os.Remove(filepath.Join(datos, "registros"))
	_ = os.MkdirAll(filepath.Join(datos, "registros", "t1"), 0o755)
	if err := PrepararDatos(datos, uid); err != nil {
		t.Fatal(err)
	}
	if dueno(t, filepath.Join(datos, "registros", "t1")) != uid {
		t.Error("registros/t1 no pasó al sensor")
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package intermediario

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	// La carpeta del sensor es de root desde V31 (con su grupo), y el enlace «registros»
	// se quita: en su lugar, una carpeta de root.
	if dueno(t, datos) != 0 {
		t.Error("la carpeta del sensor no pasó a root")
	}
	if fi, err := os.Lstat(filepath.Join(datos, "registros")); err != nil || !fi.IsDir() || dueno(t, filepath.Join(datos, "registros")) != 0 {
		t.Errorf("«registros» tenía que quedar como carpeta de root: %v", err)
	}
	// Lo que sí es suyo.
	for _, p := range []string{filepath.Join(datos, "estado"), filepath.Join(datos, "estado", "sub"),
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

// Un nodo instalado antes de V31: la carpeta del sensor y lo que monta en las trampas,
// del sensor (65532), y registros/<id> con 1777.
func nodoViejo(t *testing.T, uid int) (datos string, inodos map[string]uint64) {
	t.Helper()
	datos = filepath.Join(t.TempDir(), "sensor")
	// Root sin CAP_FOWNER no borra en una carpeta pegajosa de otro: antes de que TempDir
	// limpie, todo a root (como hace sd-motor en borrarDentro).
	t.Cleanup(func() {
		_ = filepath.WalkDir(datos, func(p string, _ fs.DirEntry, err error) error {
			if err == nil {
				_ = os.Lchown(p, 0, 0)
			}
			return nil
		})
	})
	inodos = map[string]uint64{}
	carpeta := func(p string, u int, modo os.FileMode) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(datos, p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(datos, p), modo); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(filepath.Join(datos, p), u, u); err != nil {
			t.Fatal(err)
		}
	}
	fichero := func(p string, u int, modo os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(datos, p), []byte("contenido de "+p), modo); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(filepath.Join(datos, p), u, u); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Lstat(filepath.Join(datos, p))
		inodos[p] = fi.Sys().(*syscall.Stat_t).Ino
	}
	carpeta("", uid, 0o700)
	carpeta("registros", uid, 0o755)
	carpeta("registros/t1", uid, modoRegistros)
	fichero("registros/t1/trampa.log", 1000, 0o644)
	carpeta("config", uid, 0o755)
	carpeta("config/t1", uid, 0o755)
	fichero("config/t1/0", uid, 0o644)
	fichero("licencia.json", uid, 0o644)
	fichero("estado.json", uid, 0o600)
	return datos, inodos
}

type esperado struct {
	uid, gid int
	modo     os.FileMode
}

func comprobarReparto(t *testing.T, datos string, uid int, inodos map[string]uint64) {
	t.Helper()
	for p, e := range map[string]esperado{
		"":                        {0, uid, modoCompartida | os.ModeDir},
		"registros":               {0, 0, 0o755 | os.ModeDir},
		"registros/t1":            {uid, uid, modoRegistros | os.ModeDir},
		"registros/t1/trampa.log": {1000, 1000, 0o644},
		"config":                  {0, uid, modoCompartida | os.ModeDir},
		"config/t1":               {0, uid, modoCompartida | os.ModeDir},
		"config/t1/0":             {0, uid, modoFicheroMontado},
		"licencia.json":           {0, uid, modoFicheroMontado},
		"estado.json":             {uid, uid, 0o600},
	} {
		fi, err := os.Lstat(filepath.Join(datos, p))
		if err != nil {
			t.Errorf("%s: %v", p, err)
			continue
		}
		st := fi.Sys().(*syscall.Stat_t)
		if int(st.Uid) != e.uid || int(st.Gid) != e.gid || fi.Mode() != e.modo {
			t.Errorf("%s: %d:%d %v; se esperaba %d:%d %v", p, st.Uid, st.Gid, fi.Mode(), e.uid, e.gid, e.modo)
		}
	}
	// El contenido y los inodos, intactos: las trampas en marcha siguen con sus montajes.
	for p, ino := range inodos {
		b, err := os.ReadFile(filepath.Join(datos, p))
		fi, _ := os.Lstat(filepath.Join(datos, p))
		if err != nil || string(b) != "contenido de "+p || fi.Sys().(*syscall.Stat_t).Ino != ino {
			t.Errorf("%s cambió: %q %v", p, b, err)
		}
	}
}

// TestPrepararDatosMigraNodoViejo (V31): al arrancar la versión nueva, sd-motor deja el
// camino de los montajes de root sin perder nada; dos veces, lo mismo.
func TestPrepararDatosMigraNodoViejo(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("hace falta root (herramientas/probar-montajes-root.sh lo corre en Docker)")
	}
	const uid = 65532
	datos, inodos := nodoViejo(t, uid)
	for range 2 {
		if err := PrepararDatos(datos, uid); err != nil {
			t.Fatal(err)
		}
		comprobarReparto(t, datos, uid, inodos)
	}
	r := Reglas{Datos: datos, Propietario: uid}
	for _, p := range []string{"registros/t1", "config/t1/0", "licencia.json"} {
		if err := caminoFijo(datos, p); err != nil {
			t.Errorf("%s tras migrar: %v", p, err)
		}
		if err := r.montable(filepath.Join(datos, p)); err != nil {
			t.Errorf("%s tras migrar: %v", p, err)
		}
	}
}

// comoSensor corre una orden de shell con el usuario del sensor, sin capacidades. Cada
// línea que empieza por «!» tiene que fallar; las demás, salir bien. Devuelve lo que no
// fue como se esperaba.
func comoSensor(t *testing.T, dir string, uid int, ordenes ...string) []string {
	t.Helper()
	var mal []string
	for _, o := range ordenes {
		debeFallar := strings.HasPrefix(o, "!")
		c := exec.Command("/bin/sh", "-c", strings.TrimPrefix(o, "!"))
		c.Dir = dir
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}}
		out, err := c.CombinedOutput()
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			t.Skipf("no se puede correr como el sensor (hace falta CAP_SETUID y CAP_SETGID): %v", err)
		}
		if debeFallar != (err != nil) {
			mal = append(mal, fmt.Sprintf("%s → %v %s", o, err, out))
		}
	}
	return mal
}

// TestSensorNoCambiaElCamino (V31, ZS-3): con el reparto nuevo, el sensor (65532, sin
// capacidades) no puede renombrar, borrar ni cambiar por un enlace ninguna parte del
// camino de un montaje, ni antes ni después de que sd-motor lo apruebe; sí puede lo
// suyo: escribir la configuración en el sitio, guardar su estado con un rename, borrar
// los registros rotados y crear la configuración de una trampa nueva, que sd-motor adopta.
func TestSensorNoCambiaElCamino(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("hace falta root (herramientas/probar-montajes-root.sh lo corre en Docker)")
	}
	const uid = 65532
	datos, _ := nodoViejo(t, uid)
	// El camino hasta datos tiene que poder recorrerlo el sensor, como en un nodo.
	for d := filepath.Dir(datos); d != "/" && d != filepath.Clean(os.TempDir()); d = filepath.Dir(d) {
		_ = os.Chmod(d, 0o755)
	}
	if err := PrepararDatos(datos, uid); err != nil {
		t.Fatal(err)
	}
	r := Reglas{Datos: datos, Propietario: uid}
	fuera := t.TempDir()
	if mal := comoSensor(t, datos, uid,
		// Lo que cerraba ZS-3: cambiar una carpeta del camino por un enlace.
		"!mv registros/t1 registros/t1.x",
		"!ln -s "+fuera+" registros/t9",
		"!mv registros registros.x",
		"!mv config config.x",
		"!mv config/t1 config/t1.x",
		"!rm -f config/t1/0",
		"!mv config/t1/0 config/t1/0.x",
		"!rm -f licencia.json",
		"!mv licencia.json licencia.x",
		"!chmod 777 registros",
		"!chmod 1777 config/t1",
		// Lo suyo.
		"echo nuevo > config/t1/0",
		"echo nueva > licencia.json",
		"echo e > estado.json.tmp && mv estado.json.tmp estado.json",
		"rm registros/t1/trampa.log",
		"mkdir -p config/t2 && echo c > config/t2/0",
	); len(mal) > 0 {
		t.Fatalf("no fue como se esperaba:\n%s", strings.Join(mal, "\n"))
	}
	// La configuración nueva es del sensor hasta que sd-motor la aprueba: entonces la
	// adopta, y desde ese momento el sensor tampoco la cambia por un enlace.
	if err := caminoFijo(datos, "config/t2/0"); err == nil {
		t.Fatal("config/t2 del sensor tenía que rechazarse antes de adoptarla")
	}
	if err := r.montable(filepath.Join(datos, "config/t2/0")); err != nil {
		t.Fatal(err)
	}
	if mal := comoSensor(t, datos, uid,
		"!mv config/t2 config/t2.x",
		"!rm -f config/t2/0",
		"!ln -sf "+fuera+" config/t2/0",
		"echo otra > config/t2/0",
	); len(mal) > 0 {
		t.Fatalf("tras adoptar:\n%s", strings.Join(mal, "\n"))
	}
	// La carpeta de registros de una trampa nueva la crea sd-motor, del sensor y 1777.
	if err := r.montable(filepath.Join(datos, "registros/t5")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(datos, "registros/t5")); err != nil || dueno(t, filepath.Join(datos, "registros/t5")) != uid ||
		fi.Mode() != modoRegistros|os.ModeDir {
		t.Fatalf("registros/t5: %v %v", fi.Mode(), err)
	}
	// Un componente que vuelve a ser del sensor (un nodo a medio migrar) se rechaza.
	if err := os.Lchown(filepath.Join(datos, "registros"), uid, uid); err != nil {
		t.Fatal(err)
	}
	if err := caminoFijo(datos, "registros/t1"); err == nil {
		t.Fatal("«registros» del sensor tenía que rechazarse")
	}
	if err := os.Lchown(datos, uid, uid); err != nil {
		t.Fatal(err)
	}
	if err := caminoFijo(datos, "licencia.json"); err == nil {
		t.Fatal("la carpeta del sensor suya tenía que rechazarse")
	}
}

// Un nodo que salta desde una versión con el sensor como root (0.29) trae licencia.json y
// config/ de root:root: pasan a root con el grupo del sensor, para que el sensor (que ya
// no es root) pueda reescribirlos y la trampa leerlos.
func TestPrepararDatosAdoptaLoDeUnSensorRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("hace falta root para ver los cambios de dueño (se prueba en Docker)")
	}
	const uid = 54321
	datos := filepath.Join(t.TempDir(), "sensor")
	if err := os.MkdirAll(filepath.Join(datos, "config", "t1"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(datos, "licencia.json"), filepath.Join(datos, "config", "t1", "f")} {
		if err := os.WriteFile(f, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := PrepararDatos(datos, uid); err != nil {
		t.Fatal(err)
	}
	for p, modo := range map[string]fs.FileMode{
		filepath.Join(datos, "licencia.json"):     modoFicheroMontado,
		filepath.Join(datos, "config", "t1", "f"): modoFicheroMontado,
		filepath.Join(datos, "config", "t1"):      modoCompartida,
	} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || int(st.Gid) != uid || fi.Mode()&(fs.ModePerm|fs.ModeSticky) != modo {
			t.Errorf("%s: %d:%d %v, quería 0:%d %v", p, st.Uid, st.Gid, fi.Mode(), uid, modo)
		}
	}
}

// Un nodo que viene de la 0.33.28 (KEBAPS, 2026-12-24): la carpeta de registros sin setgid,
// con lo que escribió una trampa de cuando corría con el usuario del sensor (su imagen
// nueva, 65534, no lo podía abrir y se reiniciaba en bucle) y con lo que ya ha creado una
// nueva en 0640 de su grupo (el sensor no lo podía leer). En las dos clases de carpeta, al
// arrancar sd-motor y al crear la trampa.
func TestPrepararDatosRepararRegistros(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("hace falta root para ver los cambios de dueño (se prueba en Docker)")
	}
	const uid = 54321
	for _, rel := range []string{"registros/t1", "discos/t1/registros"} {
		for como, preparar := range map[string]func(string) error{
			"arrancar": func(datos string) error { return PrepararDatos(datos, uid) },
			"crear": func(datos string) error {
				return Reglas{Datos: datos, Propietario: uid}.montable(filepath.Join(datos, rel))
			},
		} {
			t.Run(como+"/"+rel, func(t *testing.T) {
				datos, _ := nodoViejo(t, uid)
				dir := filepath.Join(datos, rel)
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				fuera := filepath.Join(t.TempDir(), "fuera")
				poner := func(p string, u int, modo os.FileMode) {
					t.Helper()
					if err := os.WriteFile(p, []byte("x"), modo); err != nil {
						t.Fatal(err)
					}
					if err := os.Chown(p, u, u); err != nil {
						t.Fatal(err)
					}
				}
				poner(fuera, uid, 0o600)
				poner(filepath.Join(dir, "viejo.json"), uid, 0o644)
				poner(filepath.Join(dir, ".semilla"), uid, 0o600)
				poner(filepath.Join(dir, "nuevo.json"), 65534, 0o640)
				if err := os.Symlink(fuera, filepath.Join(dir, "enlace")); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(fuera, filepath.Join(dir, "duro")); err != nil {
					t.Fatal(err)
				}
				// Primero de root: sin CAP_FOWNER solo se cambia el modo de lo suyo.
				if err := os.Chown(dir, 0, 0); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(dir, 0o777|os.ModeSticky); err != nil {
					t.Fatal(err)
				}
				if err := os.Chown(dir, uid, uid); err != nil {
					t.Fatal(err)
				}
				if como == "crear" {
					// El camino hasta la carpeta, de root, como lo deja sd-motor al arrancar.
					for d := filepath.Dir(dir); len(d) >= len(datos); d = filepath.Dir(d) {
						if err := os.Chown(d, 0, 0); err != nil {
							t.Fatal(err)
						}
					}
				}
				if err := preparar(datos); err != nil {
					t.Fatal(err)
				}
				for p, e := range map[string]esperado{
					dir:                              {uid, uid, modoRegistros | os.ModeDir},
					filepath.Join(dir, "viejo.json"): {65534, uid, 0o644},
					filepath.Join(dir, ".semilla"):   {65534, uid, 0o600},
					filepath.Join(dir, "nuevo.json"): {65534, uid, 0o640},
					fuera:                            {uid, uid, 0o600},
				} {
					fi, err := os.Lstat(p)
					if err != nil {
						t.Fatal(err)
					}
					st := fi.Sys().(*syscall.Stat_t)
					if int(st.Uid) != e.uid || int(st.Gid) != e.gid || fi.Mode() != e.modo {
						t.Errorf("%s: %d:%d %v; se esperaba %d:%d %v", p, st.Uid, st.Gid, fi.Mode(), e.uid, e.gid, e.modo)
					}
				}
			})
		}
	}
}

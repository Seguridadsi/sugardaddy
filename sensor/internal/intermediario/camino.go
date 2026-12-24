// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
)

// El camino de un montaje (ZS-3, V31 de la auditoría 2026-11-27).
//
// sd-motor revisa el origen de un bind (o la carpeta de un volumen de disco), pero quien
// lo monta es Docker, más tarde, resolviendo la ruta otra vez; y con unless-stopped la
// vuelve a resolver cada vez que rearranca la trampa, sin pasar por sd-motor. Revisar
// no basta: lo que cierra la ventana es que nadie más que root pueda cambiar ninguna
// parte del camino, desde la carpeta del sensor hasta la hoja. Entonces lo que se
// revisa es lo que monta Docker, hoy y en cada rearranque.
//
// Reparto (docs/diseno/aislamiento-trampas.md, «Carpetas del camino»):
//
//	datos                      root:sensor 1770  el sensor crea lo suyo; no aparta lo de root
//	datos/registros            root:root   0755  solo sd-motor crea carpetas de trampa
//	datos/registros/<id>       sensor      3777  hoja: escribe la trampa, lee y rota el sensor
//	datos/config               root:sensor 1770
//	datos/config/<id>          root:sensor 1770  la crea el sensor; sd-motor la adopta
//	datos/config/<id>/<n>      root:sensor 0664  ídem: el sensor la reescribe en el sitio
//	datos/licencia.json        root:sensor 0664  ídem
//	datos/discos               root:root   0755  sd-discos (auxiliar.go)
//	datos/discos/<id>          root:root   0755  raíz del disco (mkfs -E root_owner=0:0)
//	datos/discos/<id>/…        hoja: registros (sensor 3777) o escribibles (de la imagen)
//
// La regla que se comprueba no depende de los nombres: cada carpeta del camino es de
// root (de quien corre sd-motor) y, si otros pueden escribir en ella, lleva el bit
// pegajoso y lo que cuelga de ella en el camino también es de root. Con el bit pegajoso
// solo el dueño de la entrada o el de la carpeta la renombran o la borran, así que nadie
// sin root cambia por un enlace ninguna parte del camino. La hoja, si es una carpeta,
// puede ser de cualquiera (lo de dentro no cambia la ruta); si es un fichero, uno normal
// con un solo nombre (un enlace duro a un fichero de fuera no se monta).

// duenoCamino: el dueño que tienen que tener las carpetas del camino. Quien corre
// sd-motor: root en un nodo; en un banco sin root (probar-trampa.sh en un Mac), su
// usuario, que es también el del sensor.
var duenoCamino = os.Geteuid()

const (
	// modoCompartida: la carpeta del sensor y la de config: el grupo del sensor crea en
	// ellas, y el bit pegajoso impide que aparte lo que es de root.
	modoCompartida = 0o770 | os.ModeSticky
	// modoFicheroMontado: config/<id>/<n> y licencia.json. El sensor los reescribe en el
	// sitio (sin cambiar el inodo, que la trampa tiene montado) por su grupo y la trampa,
	// con su usuario, los lee.
	modoFicheroMontado = 0o664
	// modoRegistros: la carpeta de registros de una trampa: escribe la trampa con su usuario.
	// Con setgid, lo que crea (0640) es del grupo del sensor, que lo lee por el grupo.
	modoRegistros = 0o777 | os.ModeSticky | os.ModeSetgid
)

// montable prepara (lo que le toca a sd-motor) y comprueba el camino de ruta, el origen
// de un bind o la carpeta de un volumen de disco. Se llama al crear la trampa y al
// arrancarla. Una ruta que no existe no se monta.
func (r Reglas) montable(ruta string) error {
	datos := filepath.Clean(r.Datos)
	rel, err := filepath.Rel(datos, ruta)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return rechazar("%q is outside the sensor folder", recortar(ruta, 80))
	}
	prepararCamino(datos, rel, r.Propietario)
	return caminoFijo(datos, rel)
}

// prepararCamino: lo que sd-motor deja listo antes de comprobar. La carpeta de registros
// de una trampa nueva la crea él (el sensor ya no puede crear en registros), y lo que
// escribe el sensor para montarse (config y licencia) pasa a root. Nada de lo que hace
// aquí decide: lo que decide es caminoFijo, después. Sin errores: si algo no se puede
// preparar, caminoFijo lo rechaza.
func prepararCamino(datos, rel string, uid int) {
	raiz, err := os.OpenRoot(datos)
	if err != nil {
		return
	}
	defer raiz.Close()
	p := strings.Split(rel, string(filepath.Separator))
	switch {
	case len(p) == 2 && p[0] == "registros":
		// Normalmente la ha dejado PrepararDatos al arrancar; si no (un banco sin
		// -propietario), la crea aquí, de root.
		if _, err := raiz.Lstat("registros"); errors.Is(err, fs.ErrNotExist) {
			_ = raiz.Mkdir("registros", 0o755)
		}
		if reg := abrirPlana(raiz, "registros"); reg != nil {
			crearRegistros(reg, p[1], uid)
			repararRegistros(reg, p[1], uid)
			reg.Close()
		}
	case len(p) == 3 && p[0] == discos.Carpeta && p[2] == "registros":
		if ds := abrirPlana(raiz, discos.Carpeta); ds != nil {
			if d := abrirPlana(ds, p[1]); d != nil {
				repararRegistros(d, "registros", uid)
				d.Close()
			}
			ds.Close()
		}
	case len(p) == 3 && p[0] == "config":
		adoptar(raiz, "config", true, uid)
		cfg := abrirPlana(raiz, "config")
		if cfg == nil {
			return
		}
		defer cfg.Close()
		adoptar(cfg, p[1], true, uid)
		if id := abrirPlana(cfg, p[1]); id != nil {
			adoptar(id, p[2], false, uid)
			id.Close()
		}
	case len(p) == 1 && p[0] == "licencia.json":
		adoptar(raiz, p[0], false, uid)
	}
}

// crearRegistros: registros/<id> de una trampa nueva, del sensor y 3777, como las que ya
// había. «registros» es de root y nadie más crea en ella: no hay carrera.
func crearRegistros(reg *os.Root, id string, uid int) {
	if _, err := reg.Lstat(id); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err := reg.Mkdir(id, 0o755); err != nil {
		return
	}
	f, err := abrirMisma(reg, id, true)
	if err != nil {
		return
	}
	defer f.Close()
	// Primero el modo, mientras es suya: sd-motor no tiene CAP_FOWNER.
	_ = f.Chmod(modoRegistros)
	if uid > 0 && uid != duenoCamino {
		_ = f.Chown(uid, uid)
	}
}

// usuarioTrampas: el de las imágenes propias (nobody).
const usuarioTrampas = 65534

// repararRegistros pone al día la carpeta de registros (del sensor) de una trampa que ya
// existía antes de la 0.33.29: le da el setgid y arregla lo que tiene dentro, que ni el
// sensor ni la trampa pueden cambiar. Lo que es del sensor lo escribió una imagen de cuando
// corría con su usuario (correo, retencion-web y retencion-ssh): pasa al de ahora, que si
// no no lo abre y la trampa se reinicia en bucle. Lo que solo se lee por el grupo (0640) y
// es de otro grupo pasa al del sensor. Lo demás, un enlace o un fichero con más de un
// nombre no se tocan. Visto en KEBAPS el 2026-12-24.
func repararRegistros(padre *os.Root, nombre string, uid int) {
	if uid <= 0 || uid == duenoCamino {
		return
	}
	dir := abrirPlana(padre, nombre)
	if dir == nil {
		return
	}
	defer dir.Close()
	fi, err := dir.Stat(".")
	if err != nil || duenoDe(fi) != uid {
		return
	}
	if fi.Mode()&(os.ModePerm|os.ModeSticky|os.ModeSetgid) == 0o777|os.ModeSticky {
		if f, err := dir.Open("."); err == nil {
			// Primero de root y de su grupo: sd-motor no tiene CAP_FOWNER (solo cambia el
			// modo de lo suyo) ni CAP_FSETID (el setgid solo se queda si el grupo es suyo).
			if f.Chown(duenoCamino, os.Getegid()) == nil {
				_ = f.Chmod(modoRegistros)
				_ = f.Chown(uid, uid)
			}
			f.Close()
		}
	}
	ficheros, _ := fs.ReadDir(dir.FS(), ".")
	for _, x := range ficheros {
		fi, err := dir.Lstat(x.Name())
		if err != nil || !fi.Mode().IsRegular() || enlacesDe(fi) != 1 {
			continue
		}
		dueno := -1
		if duenoDe(fi) == uid {
			dueno = usuarioTrampas
		} else if fi.Mode()&0o044 != 0o040 || grupoDe(fi) == uid {
			continue
		}
		if f, err := abrirMisma(dir, x.Name(), false); err == nil {
			_ = f.Chown(dueno, uid)
			f.Close()
		}
	}
}

// adoptar: una carpeta o un fichero que ha creado el sensor (su usuario) pasa a root, con
// el grupo del sensor. Por el descriptor de lo que se miró: si el sensor lo cambia entre
// medias, no se toca nada que no sea suyo. Un fichero con más de un nombre no se adopta.
//
// También lo que ya es de root: lo escribió un sensor de antes, que corría como root (un
// nodo que salta de la 0.29 a esta sin pasar por las de en medio). Se quedaba root:root
// 0644, el sensor (otro usuario) no podía reescribir licencia.json, no la montaba y las
// trampas de pago no arrancaban («could not read the license»). Visto en una VM de Azure.
func adoptar(r *os.Root, nombre string, carpeta bool, uid int) {
	if r == nil || uid <= 0 || uid == duenoCamino {
		return
	}
	fi, err := r.Lstat(nombre)
	if err != nil || duenoDe(fi) != uid && (duenoDe(fi) != 0 || duenoCamino != 0) {
		return
	}
	if carpeta && !fi.IsDir() || !carpeta && (!fi.Mode().IsRegular() || enlacesDe(fi) != 1) {
		return
	}
	f, err := abrirMisma(r, nombre, carpeta)
	if err != nil {
		return
	}
	defer f.Close()
	modo := os.FileMode(modoFicheroMontado)
	if carpeta {
		modo = modoCompartida
	}
	if f.Chown(duenoCamino, uid) == nil {
		_ = f.Chmod(modo)
	}
}

// abrirMisma abre nombre dentro de r sin seguir un enlace y solo si es lo mismo que se
// mira con Lstat (para cambiar dueño y permisos por el descriptor, no por la ruta).
func abrirMisma(r *os.Root, nombre string, carpeta bool) (*os.File, error) {
	fi, err := r.Lstat(nombre)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || carpeta != fi.IsDir() {
		return nil, fmt.Errorf("%s is not what it was", nombre)
	}
	f, err := r.OpenFile(nombre, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fi2, err := f.Stat(); err != nil || !os.SameFile(fi, fi2) {
		f.Close()
		return nil, fmt.Errorf("%s changed while it was being opened", nombre)
	}
	return f, nil
}

// caminoFijo comprueba, sin cambiar nada, que nadie más que root puede cambiar ninguna
// parte del camino de datos a datos/rel. Parte a parte, desde descriptores (os.Root) y
// con Lstat: ninguna parte es un enlace, y cada carpeta que se abre es la que se miró.
func caminoFijo(datos, rel string) error {
	ruta := filepath.Join(datos, rel)
	fiDatos, err := os.Lstat(datos)
	if err != nil || !fiDatos.IsDir() {
		return rechazar("the sensor folder %s is not a plain folder", datos)
	}
	raiz, err := os.OpenRoot(datos)
	if err != nil {
		return rechazar("the sensor folder %s cannot be opened", datos)
	}
	abiertas := []*os.Root{raiz}
	defer func() {
		for _, a := range abiertas {
			a.Close()
		}
	}()
	padre, err := raiz.Stat(".")
	if err != nil || !os.SameFile(fiDatos, padre) {
		return rechazar("the sensor folder %s changed while it was being checked", datos)
	}
	actual := raiz
	partes := strings.Split(rel, string(filepath.Separator))
	for i, nombre := range partes {
		hoja := i == len(partes)-1
		donde := filepath.Join(append([]string{datos}, partes[:i+1]...)...)
		fi, err := actual.Lstat(nombre)
		if err != nil {
			return rechazar("%q does not exist: a decoy mount must be ready before it is mounted", recortar(donde, 80))
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return rechazar("%q leads outside the sensor folder (it goes through a symbolic link)", recortar(ruta, 80))
		}
		if err := fija(padre, fi); err != nil {
			return rechazar("%q could be changed by the sensor: %s", recortar(donde, 80), err)
		}
		if hoja {
			if !fi.IsDir() && (!fi.Mode().IsRegular() || enlacesDe(fi) != 1) {
				return rechazar("%q is not a folder or a plain file with a single name", recortar(donde, 80))
			}
			return nil
		}
		if !fi.IsDir() {
			return rechazar("%q is not a folder", recortar(donde, 80))
		}
		sub, err := actual.OpenRoot(nombre)
		if err != nil {
			return rechazar("%q cannot be opened", recortar(donde, 80))
		}
		abiertas = append(abiertas, sub)
		fi2, err := sub.Stat(".")
		if err != nil || !os.SameFile(fi, fi2) {
			return rechazar("%q changed while it was being checked", recortar(donde, 80))
		}
		actual, padre = sub, fi2
	}
	return nil
}

// fija: la entrada hijo de la carpeta padre solo la puede renombrar, borrar o cambiar
// root. La carpeta es de root y, si otros pueden escribir en ella, lleva el bit pegajoso
// y la entrada también es de root.
func fija(padre, hijo fs.FileInfo) error {
	if u := duenoDe(padre); u != duenoCamino {
		return fmt.Errorf("its folder belongs to user %d, not to root", u)
	}
	if padre.Mode().Perm()&0o022 == 0 {
		return nil
	}
	if padre.Mode()&os.ModeSticky == 0 {
		return errors.New("others can write in its folder, which has no sticky bit")
	}
	if u := duenoDe(hijo); u != duenoCamino {
		return fmt.Errorf("it belongs to user %d inside a shared folder", u)
	}
	return nil
}

// abrirPlana abre nombre, dentro de r, solo si es una carpeta (no un enlace) y la que se
// abre es la misma que se miró: así nadie la cambia por un enlace entre medias. nil si no.
func abrirPlana(r *os.Root, nombre string) *os.Root {
	fi, err := r.Lstat(nombre)
	if err != nil || !fi.IsDir() {
		return nil
	}
	sub, err := r.OpenRoot(nombre)
	if err != nil {
		return nil
	}
	if fi2, err := sub.Stat("."); err != nil || !os.SameFile(fi, fi2) {
		sub.Close()
		return nil
	}
	return sub
}

func duenoDe(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

func grupoDe(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}

func enlacesDe(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 0
}

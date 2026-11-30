//go:build linux

package intermediario

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
)

// PrepararDatos deja la carpeta del sensor a su usuario, que ya no es root. Es
// para los nodos de antes, donde todo era de root. Lo que escriben las trampas
// (sus registros y sus discos) no cambia de dueño: el honeypot sigue siendo quien
// escribe en ellos. Solo sus carpetas de registros pasan al sensor (1777, con el
// bit pegajoso), para que pueda borrar lo rotado que ya ha leído. La carpeta de los
// discos se queda de root (el auxiliar la devuelve a root si era del sensor).
//
// La carpeta es del sensor, y sd-motor corre como root: nunca se sigue un enlace que
// haya dentro (C20, auditoría 2026-11-27). Todo se recorre desde os.Root, cada carpeta
// se abre comprobando que es la misma que se miró con Lstat, y los chown son Lchown.
// «anfitrion» es de root (los hechos del appliance, C11) y no se toca.
func PrepararDatos(datos string, uid int) error {
	if err := os.MkdirAll(datos, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(datos); err != nil {
		return err
	} else if !fi.IsDir() {
		return fmt.Errorf("the sensor folder %s is not a plain folder", datos)
	}
	_ = os.Lchown(datos, uid, uid)
	raiz, err := os.OpenRoot(datos)
	if err != nil {
		return err
	}
	defer raiz.Close()
	entradas, err := fs.ReadDir(raiz.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entradas {
		switch e.Name() {
		case "anfitrion":
			// Los hechos que deja root en el appliance: ni se cambian de dueño ni se siguen.
		case "registros":
			sub := abrirPlana(raiz, e.Name())
			if sub == nil {
				continue
			}
			_ = raiz.Lchown(e.Name(), uid, uid)
			carpetasDe(sub, "", uid)
			sub.Close()
		case discos.Carpeta:
			// La de los discos no: es de root (la usa el servicio de discos, que es
			// root, y nada de lo que hay en ella puede cambiarlo el sensor, F8). Solo
			// las carpetas de registros de dentro de cada disco son suyas.
			if sub := abrirPlana(raiz, e.Name()); sub != nil {
				carpetasDe(sub, "registros", uid)
				sub.Close()
			}
		default:
			// Lo que escribe el sensor: su estado, sus colas, la configuración de las trampas.
			_ = raiz.Lchown(e.Name(), uid, uid)
			sub := abrirPlana(raiz, e.Name())
			if sub == nil {
				continue
			}
			_ = fs.WalkDir(sub.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
				if err == nil && p != "." {
					_ = sub.Lchown(p, uid, uid)
				}
				return nil
			})
			sub.Close()
		}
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

// carpetasDe: raiz/<id>[/sub] pasa a ser del sensor, sin tocar lo de dentro ni seguir enlaces.
func carpetasDe(raiz *os.Root, sub string, uid int) {
	ids, _ := fs.ReadDir(raiz.FS(), ".")
	for _, i := range ids {
		if !i.IsDir() {
			continue
		}
		if sub == "" {
			_ = raiz.Lchown(i.Name(), uid, uid)
			continue
		}
		d := abrirPlana(raiz, i.Name())
		if d == nil {
			continue
		}
		if fi, err := d.Lstat(sub); err == nil && fi.IsDir() {
			_ = d.Lchown(sub, uid, uid)
		}
		d.Close()
	}
}

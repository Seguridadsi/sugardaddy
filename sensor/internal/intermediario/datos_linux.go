// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package intermediario

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
)

// PrepararDatos reparte la carpeta del sensor en cada arranque de sd-motor, antes de
// atender al sensor (que espera a que sd-motor esté sano). Es también la migración de
// los nodos ya instalados: idempotente, sin mover ni borrar datos y sin cambiar ningún
// inodo, así que las trampas en marcha siguen con sus montajes.
//
// El camino de lo que se monta en una trampa es de root (camino.go, ZS-3 y V31): la
// propia carpeta (root con el grupo del sensor, 1770, para que el sensor siga creando y
// renombrando lo suyo), «registros» (root, 0755), «config» (root:sensor 1770) con sus
// carpetas y ficheros de trampa, y licencia.json. Lo que escribe una trampa (sus
// registros y sus discos) no cambia de dueño: registros/<id> sigue siendo del sensor,
// 1777, para que lea y borre lo rotado. La carpeta de los discos se queda de root (el
// auxiliar la devuelve a root si era del sensor). Lo demás (su estado, sus colas) es
// del sensor.
//
// La carpeta la ha tenido el sensor, y sd-motor corre como root: nunca se sigue un
// enlace que haya dentro (C20, auditoría 2026-11-27). Todo se recorre desde os.Root,
// cada carpeta se abre comprobando que es la misma que se miró con Lstat, y los cambios
// de dueño son Lchown o van por el descriptor. «anfitrion» es de root (los hechos del
// appliance, C11) y no se toca.
func PrepararDatos(datos string, uid int) error {
	if err := os.MkdirAll(datos, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(datos)
	if err != nil {
		return err
	} else if !fi.IsDir() {
		return fmt.Errorf("the sensor folder %s is not a plain folder", datos)
	}
	d, err := os.OpenFile(datos, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	if fi2, err := d.Stat(); err != nil || !os.SameFile(fi, fi2) {
		d.Close()
		return fmt.Errorf("the sensor folder %s changed while it was being opened", datos)
	}
	// Primero el dueño: sd-motor no tiene CAP_FOWNER y solo cambia el modo de lo suyo.
	err = d.Chown(duenoCamino, uid)
	if err == nil {
		err = d.Chmod(modoCompartida)
	}
	d.Close()
	if err != nil {
		return fmt.Errorf("the sensor folder %s cannot be handed to root: %w", datos, err)
	}
	raiz, err := os.OpenRoot(datos)
	if err != nil {
		return err
	}
	defer raiz.Close()
	grupoRoot := -1
	if duenoCamino == 0 {
		grupoRoot = 0
	}
	if err := carpetaDeRoot(raiz, "registros", grupoRoot, 0o755); err != nil {
		return err
	}
	if err := carpetaDeRoot(raiz, "config", uid, modoCompartida); err != nil {
		return err
	}
	entradas, err := fs.ReadDir(raiz.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entradas {
		switch e.Name() {
		case "anfitrion":
			// Los hechos que deja root en el appliance: ni se cambian de dueño ni se siguen.
		case "registros":
			if sub := abrirPlana(raiz, e.Name()); sub != nil {
				registrosDe(sub, uid)
				sub.Close()
			}
		case "config":
			if sub := abrirPlana(raiz, e.Name()); sub != nil {
				configDe(sub, uid)
				sub.Close()
			}
		case "licencia.json":
			adoptar(raiz, e.Name(), false, uid)
		case discos.Carpeta:
			// La de los discos no: es de root (la usa el servicio de discos, que es
			// root, y nada de lo que hay en ella puede cambiarlo el sensor, F8). Solo
			// las carpetas de registros de dentro de cada disco son suyas.
			if sub := abrirPlana(raiz, e.Name()); sub != nil {
				registrosDeDiscos(sub, uid)
				sub.Close()
			}
		default:
			// Lo que escribe el sensor: su estado, sus colas, sus relevos.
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

// carpetaDeRoot deja nombre como carpeta de root (con el grupo gid; -1, el que tenga) y
// modo. Si en su lugar hay otra cosa (un enlace que dejó el sensor cuando la carpeta del
// sensor era suya), se quita el enlace o se aparta lo demás con otro nombre: nada se borra.
func carpetaDeRoot(raiz *os.Root, nombre string, gid int, modo os.FileMode) error {
	fi, err := raiz.Lstat(nombre)
	switch {
	case err == nil && fi.Mode()&fs.ModeSymlink != 0:
		if err := raiz.Remove(nombre); err != nil {
			return err
		}
	case err == nil && !fi.IsDir():
		if err := raiz.Rename(nombre, nombre+".apartado"); err != nil {
			return err
		}
	}
	if err := raiz.Mkdir(nombre, 0o755); err != nil && !os.IsExist(err) {
		return err
	}
	f, err := abrirMisma(raiz, nombre, true)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Chown(duenoCamino, gid); err != nil {
		return err
	}
	return f.Chmod(modo)
}

// registrosDe: registros/<id> sigue siendo del sensor (lee y borra lo rotado); lo de
// dentro, solo lo que arregla repararRegistros. Un enlace en lugar de una carpeta de trampa, que el sensor ya no puede
// quitar, se quita (nunca se monta: caminoFijo lo rechaza).
func registrosDe(reg *os.Root, uid int) {
	ids, _ := fs.ReadDir(reg.FS(), ".")
	for _, i := range ids {
		switch {
		case i.IsDir():
			_ = reg.Lchown(i.Name(), uid, uid)
			repararRegistros(reg, i.Name(), uid)
		case i.Type()&fs.ModeSymlink != 0:
			_ = reg.Remove(i.Name())
		}
	}
}

// configDe: cada config/<id> y sus ficheros pasan a root con el grupo del sensor (como
// los adopta sd-motor al crear una trampa).
func configDe(cfg *os.Root, uid int) {
	ids, _ := fs.ReadDir(cfg.FS(), ".")
	for _, i := range ids {
		if !i.IsDir() {
			continue
		}
		adoptar(cfg, i.Name(), true, uid)
		d := abrirPlana(cfg, i.Name())
		if d == nil {
			continue
		}
		ficheros, _ := fs.ReadDir(d.FS(), ".")
		for _, f := range ficheros {
			if f.Type().IsRegular() {
				adoptar(d, f.Name(), false, uid)
			}
		}
		d.Close()
	}
}

// registrosDeDiscos: discos/<id>/registros pasa a ser del sensor, sin seguir enlaces;
// lo de dentro, solo lo que arregla repararRegistros.
func registrosDeDiscos(raiz *os.Root, uid int) {
	ids, _ := fs.ReadDir(raiz.FS(), ".")
	for _, i := range ids {
		if !i.IsDir() {
			continue
		}
		d := abrirPlana(raiz, i.Name())
		if d == nil {
			continue
		}
		if fi, err := d.Lstat("registros"); err == nil && fi.IsDir() {
			_ = d.Lchown("registros", uid, uid)
			repararRegistros(d, "registros", uid)
		}
		d.Close()
	}
}

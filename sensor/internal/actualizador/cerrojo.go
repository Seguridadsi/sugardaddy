// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// FicheroCerrojoCompose es el cerrojo (flock) que comparten instalar.sh y quien cambia los
// contenedores del nodo: el actualizador (versiones solo de imágenes), el auxiliar de la
// configuración y los de las CA. Visto en OrbStack en dos de tres instalaciones: el instalador
// recreaba https a la vez que el auxiliar de la CA de sensores y uno de los dos fallaba con
// «is already in use by container». Va en la carpeta del nodo, que todos ven (el actualizador
// y sus auxiliares la montan), y flock es del núcleo: vale entre procesos de contenedores
// distintos sobre el mismo fichero.
const FicheroCerrojoCompose = ".cerrojo-compose"

// EsperaCerrojoCompose: lo más que se espera a quien lo tiene. El instalador lo tiene mientras
// arranca el nodo (`up --wait`, con imágenes ya bajadas), que no pasa de unos minutos.
const EsperaCerrojoCompose = 10 * time.Minute

// pausaCerrojo: cada cuánto se vuelve a intentar.
var pausaCerrojo = 500 * time.Millisecond

// CerrojoCompose toma el cerrojo de la carpeta del nodo dir, esperando como mucho espera (o
// hasta que se acabe ctx). Devuelve con qué soltarlo. Sin carpeta, o si el fichero no se
// puede abrir (una carpeta de solo lectura en un nodo antiguo), no hay cerrojo y se sigue
// como antes: coordinar no puede dejar al nodo sin poder actualizarse.
func CerrojoCompose(ctx context.Context, dir string, espera time.Duration) (func(), error) {
	nada := func() {}
	if dir == "" {
		return nada, nil
	}
	f, err := os.OpenFile(filepath.Join(dir, FicheroCerrojoCompose), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nada, nil
	}
	if espera <= 0 {
		espera = EsperaCerrojoCompose
	}
	hasta := time.Now().Add(espera)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			// Un sistema de ficheros sin flock: como sin cerrojo.
			f.Close()
			return nada, nil
		}
		if time.Now().After(hasta) {
			f.Close()
			return nil, errors.New("the node containers are being changed by someone else (the installer?); it will be tried again")
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(pausaCerrojo):
		}
	}
}

// composeSinCerrojo: lo que compose solo lee y no cambia ningún contenedor.
func composeSinCerrojo(args []string) bool {
	return len(args) > 0 && args[0] == "config"
}

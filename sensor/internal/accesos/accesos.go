// SPDX-License-Identifier: AGPL-3.0-only

// Package accesos comprueba en el sensor los accesos cebo que llegan a las trampas
// de destino (docs/diseno/claves-accesos-cebo.md). Un acceso cebo lleva una marca
// (marca_nodo.go de las trampas): un HMAC con la clave de la trampa que lo repartió.
// Comprobarla exige la clave, y con la clave se fabrica: por eso las claves de las
// emisoras se quedan aquí y cada trampa que las pide (${sd.accesos}) recibe solo la
// ruta de un socket Unix propio, en su carpeta de registros, por el que pregunta
// «¿es buena esta marca?» y recibe un byte, '1' o '0'. Con su contenedor
// comprometido se puede preguntar, no fabricar: la marca lleva 64 bits de MAC y las
// preguntas de cada trampa tienen tope.
package accesos

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Socket es el nombre del socket dentro de la carpeta de registros de la trampa.
const Socket = ".accesos.sock"

const (
	// maxClaves: las que se toman como mucho (las mismas que deja pasar
	// despliegue.esAccesos).
	maxClaves = 32
	// TopePorMinuto: las preguntas que contesta a una trampa en un minuto; las
	// demás, «no». Cada una es un inicio de sesión con un secreto con forma de
	// acceso cebo: un atacante de verdad no llega, y a quien quiera acertar una
	// MAC de 64 bits no le sirve de nada.
	TopePorMinuto = 60
	// espera: lo que tiene la trampa para mandar la pregunta.
	espera = 2 * time.Second
	// largoMarca: los 32 hex de una marca.
	largoMarca = 32
)

// Trampa es lo que necesita el servidor de una trampa: la carpeta de registros
// donde la lee el sensor (la misma que ve su contenedor) y las claves de las
// emisoras del nodo («hex64,hex64,…», lo que manda la consola).
type Trampa struct {
	Dir    string
	Claves string
}

// Servidor tiene un socket abierto por trampa.
type Servidor struct {
	// aviso se llama una vez por minuto y trampa cuando se pasa del tope.
	aviso func(trampa string, preguntas int)
	ahora func() time.Time

	mu        sync.Mutex
	oyentes   map[string]*oyente
	cerrado   bool
	esperando sync.WaitGroup
}

type oyente struct {
	ln     net.Listener
	dir    string
	ruta   string
	fi     os.FileInfo
	claves [][]byte // bajo Servidor.mu

	minuto    time.Time
	preguntas int
	avisado   bool
}

// Nuevo da un servidor sin ningún socket. aviso puede ser nil.
func Nuevo(aviso func(trampa string, preguntas int)) *Servidor {
	return &Servidor{aviso: aviso, ahora: time.Now, oyentes: map[string]*oyente{}}
}

// Poner deja un socket escuchando por cada trampa de la lista, con sus claves, y
// cierra el de las que ya no están. Un socket que ha desaparecido (la carpeta se
// rehízo, la trampa pasó a su disco) se vuelve a abrir. Sin servidor (nil), nada.
func (s *Servidor) Poner(trampas map[string]Trampa) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cerrado {
		return
	}
	for id, o := range s.oyentes {
		t, sigue := trampas[id]
		if sigue && t.Dir == o.dir && o.vivo() {
			continue
		}
		o.cerrar()
		delete(s.oyentes, id)
	}
	for id, t := range trampas {
		claves := leerClaves(t.Claves)
		if o, ok := s.oyentes[id]; ok {
			o.claves = claves
			continue
		}
		o, err := escuchar(t.Dir)
		if err != nil {
			slog.Warn("bait access socket", "trampa", id, "err", err)
			continue
		}
		o.claves = claves
		s.oyentes[id] = o
		s.esperando.Add(1)
		go s.atender(id, o)
	}
}

// Cerrar cierra todos los sockets y espera a que acaben.
func (s *Servidor) Cerrar() {
	s.mu.Lock()
	s.cerrado = true
	for id, o := range s.oyentes {
		o.cerrar()
		delete(s.oyentes, id)
	}
	s.mu.Unlock()
	s.esperando.Wait()
}

// escuchar abre el socket en dir. Uno viejo (de un sensor anterior) se quita; lo que
// no sea un socket no se toca.
func escuchar(dir string) (*oyente, error) {
	ruta := filepath.Join(dir, Socket)
	if fi, err := os.Lstat(ruta); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, errors.New(Socket + " exists and is not a socket")
		}
		if err := os.Remove(ruta); err != nil {
			return nil, err
		}
	}
	ln, err := enlazar(dir)
	if err != nil {
		return nil, err
	}
	// El honeypot corre con su propio usuario: tiene que poder conectarse.
	if err := os.Chmod(ruta, 0o666); err != nil {
		_ = ln.Close()
		return nil, err
	}
	fi, err := os.Lstat(ruta)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &oyente{ln: ln, dir: dir, ruta: ruta, fi: fi}, nil
}

// enlazar abre el socket en dir. La ruta de un socket Unix no pasa de 108 bytes y la
// carpeta de una trampa puede ser más larga (su id llega a 128): en Linux se enlaza
// por /proc/self/fd/<carpeta>/, que siempre es corta.
func enlazar(dir string) (net.Listener, error) {
	if runtime.GOOS != "linux" {
		return net.Listen("unix", filepath.Join(dir, Socket))
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ln, err := net.Listen("unix", fmt.Sprintf("/proc/self/fd/%d/%s", f.Fd(), Socket))
	if err != nil {
		return nil, err
	}
	// Al cerrarlo, Go borraría la ruta corta, que ya no es esta carpeta: se borra
	// aparte (cerrar).
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	return ln, nil
}

// cerrar cierra el socket y lo quita si sigue siendo el nuestro.
func (o *oyente) cerrar() {
	_ = o.ln.Close()
	if o.vivo() {
		_ = os.Remove(o.ruta)
	}
}

// vivo: el socket sigue en su sitio y es el nuestro.
func (o *oyente) vivo() bool {
	fi, err := os.Lstat(o.ruta)
	return err == nil && os.SameFile(fi, o.fi)
}

// atender contesta de una en una: una trampa que se queda colgada solo se retrasa
// a sí misma.
func (s *Servidor) atender(id string, o *oyente) {
	defer s.esperando.Done()
	for {
		c, err := o.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		s.contestar(id, o, c)
	}
}

func (s *Servidor) contestar(id string, o *oyente, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(espera))
	linea, err := bufio.NewReaderSize(c, 64).ReadSlice('\n')
	if err != nil {
		return
	}
	m := strings.TrimSpace(string(linea))
	s.mu.Lock()
	pasa := o.contar(s.ahora())
	var avisar int
	if !pasa && !o.avisado {
		o.avisado, avisar = true, o.preguntas
	}
	claves := o.claves
	s.mu.Unlock()
	if avisar > 0 && s.aviso != nil {
		s.aviso(id, avisar)
	}
	r := []byte{'0'}
	if pasa && esBuena(claves, m) {
		r[0] = '1'
	}
	_, _ = c.Write(r)
}

// contar apunta una pregunta y dice si entra en el tope de su minuto.
func (o *oyente) contar(ahora time.Time) bool {
	minuto := ahora.Truncate(time.Minute)
	if !minuto.Equal(o.minuto) {
		o.minuto, o.preguntas, o.avisado = minuto, 0, false
	}
	o.preguntas++
	return o.preguntas <= TopePorMinuto
}

// leerClaves lee «hex64,hex64,…»; lo que no sea una clave se salta.
func leerClaves(v string) [][]byte {
	var ks [][]byte
	for _, p := range strings.Split(v, ",") {
		k, err := hex.DecodeString(strings.TrimSpace(p))
		if err == nil && len(k) == 32 && len(ks) < maxClaves {
			ks = append(ks, k)
		}
	}
	return ks
}

func esBuena(claves [][]byte, m string) bool {
	for _, k := range claves {
		if esMarca(k, m) {
			return true
		}
	}
	return false
}

// esMarca y hmacMarca: lo mismo que marca_nodo.go de las trampas (la prueba lo
// comprueba con marcas hechas allí).
func esMarca(k []byte, m string) bool {
	if k == nil || len(m) != largoMarca {
		return false
	}
	b, err := hex.DecodeString(m)
	if err != nil || hex.EncodeToString(b) != m {
		return false
	}
	velo := hmacMarca(k, "velo", b[8:])[:8]
	p := make([]byte, 8)
	for i := range p {
		p[i] = b[i] ^ velo[i]
	}
	return hmac.Equal(b[8:], hmacMarca(k, "mac", p)[:8])
}

func hmacMarca(k []byte, etiqueta string, partes ...[]byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("sd-marca/1/" + etiqueta))
	for _, p := range partes {
		m.Write([]byte{0})
		m.Write(p)
	}
	return m.Sum(nil)
}

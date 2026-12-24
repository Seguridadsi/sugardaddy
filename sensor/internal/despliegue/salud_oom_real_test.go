// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/intermediario"
	"github.com/kinomakino/sugardaddy/sensor/internal/salud"
)

// Prueba de banco, con un Docker de verdad (SD_BANCO_DOCKER=<socket>, p. ej.
// /var/run/docker.sock): un contenedor con una etiqueta de trampa, 16 MB de tope y política
// unless-stopped se queda sin memoria una y otra vez. La lectura va por sd-motor de verdad
// (intermediario.Servidor delante del socket) y la muestra de salud tiene que decir
// «SinMemoria» aunque la bandera OOMKilled de inspect ya se haya borrado.
// Un contenedor ajeno (sin la etiqueta) que también se queda sin memoria no tiene que salir.
func TestMemoriaDeVerdadEnUnContenedorConTope(t *testing.T) {
	sock := os.Getenv("SD_BANCO_DOCKER")
	if sock == "" {
		t.Skip("SD_BANCO_DOCKER sin definir: prueba de banco con un Docker de verdad")
	}
	caidas.Lock()
	caidas.m = map[string]*caida{}
	caidas.Unlock()
	imagen := os.Getenv("SD_BANCO_IMAGEN")
	if imagen == "" {
		imagen = "alpine:3.22"
	}
	pid := os.Getpid()
	nombre := func(s string) string {
		return "sd-oomprueba-" + s + "-" + strings.TrimSpace(time.Now().Format("150405")) + "-" + strconv.Itoa(pid)
	}
	tramp, ajeno := nombre("trampa"), nombre("ajeno")
	limpiar := func() {
		for _, n := range []string{tramp, ajeno} {
			_ = exec.Command("docker", "rm", "-f", n).Run()
		}
	}
	limpiar()
	t.Cleanup(limpiar)
	// La que come memoria hasta que el motor la mata (dobla una cadena).
	come := []string{"sh", "-c", `a=xxxxxxxxxxxxxxxx; while true; do a="$a$a"; done`}
	args := func(n string, etiqueta bool) []string {
		a := []string{"run", "-d", "--name", n, "--memory", "16m", "--memory-swap", "16m", "--restart", "unless-stopped"}
		if etiqueta {
			a = append(a, "--label", "sugardaddy.trampa=oom-banco", "--label", "sugardaddy.sensor=banco")
		}
		return append(append(a, imagen), come...)
	}
	if out, err := exec.Command("docker", args(tramp, true)...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	if out, err := exec.Command("docker", args(ajeno, false)...).CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}

	// sd-motor delante del socket de verdad.
	dir, err := os.MkdirTemp("", "sdm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	motor := filepath.Join(dir, "m.sock")
	ln, err := net.Listen("unix", motor)
	if err != nil {
		t.Fatal(err)
	}
	srv := &intermediario.Servidor{Docker: sock, UsarRunsc: true}
	ctx, cancelar := context.WithCancel(context.Background())
	defer cancelar()
	go func() { _ = srv.Escuchar(ctx, ln) }()
	d := docker.Nuevo(motor)

	go VigilarMemoria(ctx, d)

	hasta := time.Now().Add(90 * time.Second)
	var visto salud.Trampa
	for time.Now().Before(hasta) {
		ts := sumarCaidas([]salud.Trampa{{ID: "oom-banco"}, {ID: "nadie"}}, time.Now())
		if ts[0].SinMemoria {
			visto = ts[0]
			if ts[1].SinMemoria {
				t.Fatal("una trampa que no existe salió sin memoria")
			}
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !visto.SinMemoria {
		t.Fatal("el oom del contenedor con tope no llegó a la muestra de salud en 90 s")
	}
	// Lo que lee el sensor del contenedor ahora: la bandera suele estar ya borrada por el reinicio.
	lista, err := d.ListarConEtiqueta(ctx, "sugardaddy.trampa=oom-banco")
	if err != nil || len(lista) != 1 {
		t.Fatalf("lista: %v %v", lista, err)
	}
	r := contenedorSalud(ctx, d, "oom-banco", lista[0])
	t.Logf("oom visto por eventos; en inspect SinMemoria=%v (bandera al instante de mirar), reinicios=%d", r.SinMemoria, r.Reinicios)

	// El ajeno no se anota nunca, aunque haya muerto igual: sd-motor filtra por etiqueta.
	caidas.Lock()
	n := len(caidas.m)
	caidas.Unlock()
	if n != 1 {
		t.Fatalf("se anotó más de una trampa: %d", n)
	}
	// Y por su socket no se puede pedir otra cosa.
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", motor)
	}}}
	resp, err := c.Get("http://motor/events?until=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("until por sd-motor: %d", resp.StatusCode)
	}
}

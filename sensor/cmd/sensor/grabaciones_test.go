// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// registroTty escribe un registro como cowrie/core/ttylog.py (<iLiiLL + datos).
func registroTty(b *bytes.Buffer, op, dir int32, seg uint32, datos string) {
	cab := make([]byte, ttyCabecera)
	binary.LittleEndian.PutUint32(cab[0:], uint32(op))
	binary.LittleEndian.PutUint32(cab[8:], uint32(len(datos)))
	binary.LittleEndian.PutUint32(cab[12:], uint32(dir))
	binary.LittleEndian.PutUint32(cab[16:], seg)
	b.Write(cab)
	b.WriteString(datos)
}

func ttylogDePrueba() []byte {
	var b bytes.Buffer
	registroTty(&b, 1, 0, 1000, "")          // OP_OPEN
	registroTty(&b, 3, 2, 1000, "$ \x1b[0m") // lo que ve
	registroTty(&b, 3, 1, 1001, "ls")        // lo que teclea
	registroTty(&b, 3, 2, 1001, "ls")        // su eco
	registroTty(&b, 3, 1, 1001, "\r")        // Intro
	registroTty(&b, 3, 2, 1001, "\r\nbin  etc\r\n")
	registroTty(&b, 3, 3, 1002, "uname\n") // la orden de un canal exec
	registroTty(&b, 2, 0, 1003, "")        // OP_CLOSE
	return b.Bytes()
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// TestHashEntradaTtylog: el mismo sha256 que ttylog_inputhash de Cowrie, el
// de todo lo que no es salida, con el que nombra el fichero.
func TestHashEntradaTtylog(t *testing.T) {
	if got, want := hashEntradaTtylog(ttylogDePrueba()), sha("ls\runame\n"); got != want {
		t.Fatalf("hash de la entrada = %s, quería %s", got, want)
	}
	// Una cabecera a medias termina la lectura; unos datos cortados cuentan.
	b := ttylogDePrueba()
	if got := hashEntradaTtylog(append(b, 1, 2, 3)); got != sha("ls\runame\n") {
		t.Fatalf("una cabecera incompleta cambió el hash: %s", got)
	}
	var c bytes.Buffer
	registroTty(&c, 3, 1, 1, "abcdef")
	if got := hashEntradaTtylog(c.Bytes()[:ttyCabecera+3]); got != sha("abc") {
		t.Fatalf("datos cortados: %s", got)
	}
	if got := hashEntradaTtylog(nil); got != sha("") {
		t.Fatalf("vacío: %s", got)
	}
}

func cierreTtylog(id, shasum, ruta string, duplicado any) evento.Evento {
	return evento.Evento{
		ID: id, Sensor: "s1", Accion: "otra",
		Trampa: evento.Trampa{ID: "t1"},
		Detalle: map[string]any{"eventid": "cowrie.log.closed", "ttylog": ruta,
			"shasum": shasum, "duplicate": duplicado, "size": 120.0},
	}
}

// TestEncolarGrabacion: la grabación se apunta solo si la consola la admite,
// no es un duplicado y la ruta es la de su sha256; no depende de la captura de
// binarios.
func TestEncolarGrabacion(t *testing.T) {
	ruta := "/cowrie/cowrie-git/var/lib/cowrie/tty/" + shaBueno
	sin := &sensor{plan: &plan.Plan{Sensor: "s1", Admite: []string{"origen.oculta", "artefactos"}}}
	sin.encolarArtefacto(cierreTtylog("ev-1", shaBueno, ruta, false))
	if len(sin.artefactos) != 0 {
		t.Fatalf("sin «grabaciones» en el plan no debía apuntar la grabación: %+v", sin.artefactos)
	}
	s := &sensor{plan: &plan.Plan{Sensor: "s1", Admite: []string{plan.Grabaciones}}}
	s.encolarArtefacto(cierreTtylog("ev-2", shaBueno, ruta, true))    // duplicado
	s.encolarArtefacto(cierreTtylog("ev-3", shaBueno, ruta, "false")) // no es un booleano
	s.encolarArtefacto(cierreTtylog("ev-4", shaBueno, "/etc/passwd", false))
	s.encolarArtefacto(cierreTtylog("ev-5", "x", ruta, false))
	s.encolarArtefacto(cierreTtylog("ev-6", shaBueno, "/cowrie/../"+shaBueno, false))
	if len(s.artefactos) != 0 {
		t.Fatalf("no debía apuntar estas: %+v", s.artefactos)
	}
	s.encolarArtefacto(cierreTtylog("ev-7", strings.ToUpper(shaBueno), ruta, false))
	if len(s.artefactos) != 1 {
		t.Fatalf("debía apuntar la grabación: %+v", s.artefactos)
	}
	if p := s.artefactos[0]; p.tipo != tipoTtylog || p.sha256 != shaBueno || p.outfile != ruta || p.nombre != "" {
		t.Fatalf("grabación mal apuntada: %+v", p)
	}
	// Con «grabaciones» pero sin «artefactos», un binario no se apunta.
	s.encolarArtefacto(descarga("ev-8", shaBueno, "/tmp/"+shaBueno))
	if len(s.artefactos) != 1 {
		t.Fatalf("sin captura no debía apuntar el binario: %+v", s.artefactos)
	}
}

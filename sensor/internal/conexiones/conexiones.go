// SPDX-License-Identifier: AGPL-3.0-only

// Package conexiones es lo que ve el propio sensor de las conexiones TCP que llegan
// a sus trampas, sin fiarse de lo que escriben ellas (ZS-7, índice 5 de la auditoría
// de código del 2026-11-27).
//
// La sesión «establecida» y la IP de origen de un evento las escribe el proceso de
// la trampa en su registro: una trampa tomada puede inventarse cualquiera. Aquí se
// leen de la tabla de seguimiento de conexiones del núcleo de la máquina (conntrack),
// que solo tiene una conexión TCP completa si el otro extremo de verdad contestó.
//
// Lo lee una sonda efímera con la imagen del propio sensor, en la red de la máquina
// y con NET_ADMIN (ver motor.Conexiones). Por netlink, y si no, por
// /proc/net/nf_conntrack. Si ninguna de las dos se puede leer (sin el módulo, Docker
// sin root, Docker Desktop, WSL), no hay confirmación: el evento queda como «dicho»,
// nunca como confirmado.
package conexiones

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Flujo es una conexión TCP completa que el núcleo ha visto llegar de fuera a un
// contenedor: Origen es quien la abrió y Respuesta:Puerto, quien contestó (la trampa,
// tras la traducción de los puertos publicados).
type Flujo struct {
	Origen    netip.Addr
	Respuesta netip.Addr
	Puerto    uint16
}

// Lo que escribe la sonda: una cabecera, un flujo por línea y una línea de cierre.
// Sin la de cierre, la salida no está entera y no vale.
const (
	Cabecera = "conexiones v1"
	cierre   = "fin"
	// Tope de flujos que se escriben: el sensor lee la salida de la sonda con un
	// límite. Pasado, la salida va marcada como cortada.
	MaxFlujos = 8000
	// Código de salida de la sonda cuando no puede leer las conexiones de la máquina.
	SalidaNoAccesible = 3
)

// ErrNoAccesible: la máquina no deja leer sus conexiones (sin permiso, sin el módulo).
var ErrNoAccesible = errors.New("the connection tracking table of this machine cannot be read")

// Main es la orden «conexiones» de la sonda: lee las conexiones TCP completas de la
// máquina y las escribe en w. Devuelve el código de salida.
func Main(w io.Writer) int {
	flujos, via, err := Volcar()
	if err != nil {
		fmt.Fprintln(w, "error:", err)
		if errors.Is(err, ErrNoAccesible) {
			return SalidaNoAccesible
		}
		return 1
	}
	Escribir(w, via, flujos)
	return 0
}

// Volcar lee las conexiones de la máquina: primero por netlink y, si no se puede, por
// /proc/net/nf_conntrack. Solo las TCP completas que llegaron a otro sitio del que
// pedía el que llamó (un puerto publicado de un contenedor).
func Volcar() ([]Flujo, string, error) {
	f, errNL := volcarNetlink()
	if errNL == nil {
		return elegir(f), "netlink", nil
	}
	f, errProc := volcarProc()
	if errProc == nil {
		return elegir(f), "proc", nil
	}
	return nil, "", fmt.Errorf("%w (netlink: %v; proc: %v)", ErrNoAccesible, errNL, errProc)
}

// Escribir deja la salida de la sonda: cabecera, flujos (sin repetir y con tope) y cierre.
func Escribir(w io.Writer, via string, flujos []Flujo) {
	b := bufio.NewWriter(w)
	defer b.Flush()
	fmt.Fprintln(b, Cabecera, via)
	vistos := map[Flujo]bool{}
	cortada := false
	for _, f := range flujos {
		if vistos[f] {
			continue
		}
		if len(vistos) >= MaxFlujos {
			cortada = true
			break
		}
		vistos[f] = true
		fmt.Fprintln(b, f.Origen, f.Respuesta, f.Puerto)
	}
	fmt.Fprintln(b, cierre, len(vistos), cortada)
}

// Salida es lo que el sensor entiende de lo que escribió la sonda.
type Salida struct {
	Via     string
	Flujos  []Flujo
	Cortada bool
}

// Leer entiende la salida de la sonda. Sin cabecera o sin cierre, error: una salida a
// medias no confirma nada.
func Leer(texto string) (Salida, error) {
	var s Salida
	lineas := strings.Split(strings.TrimSpace(texto), "\n")
	if len(lineas) < 2 {
		return s, errors.New("the connections probe returned nothing")
	}
	via, ok := strings.CutPrefix(strings.TrimSpace(lineas[0]), Cabecera+" ")
	if !ok {
		return s, errors.New("the connections probe returned something unexpected")
	}
	s.Via = via
	fin := strings.Fields(lineas[len(lineas)-1])
	if len(fin) != 3 || fin[0] != cierre {
		return s, errors.New("the connections probe output is incomplete")
	}
	n, err := strconv.Atoi(fin[1])
	if err != nil {
		return s, errors.New("the connections probe output is incomplete")
	}
	s.Cortada = fin[2] == "true"
	for _, l := range lineas[1 : len(lineas)-1] {
		c := strings.Fields(l)
		if len(c) != 3 {
			return s, errors.New("the connections probe returned something unexpected")
		}
		o, err1 := netip.ParseAddr(c[0])
		r, err2 := netip.ParseAddr(c[1])
		p, err3 := strconv.ParseUint(c[2], 10, 16)
		if err1 != nil || err2 != nil || err3 != nil {
			return s, errors.New("the connections probe returned something unexpected")
		}
		s.Flujos = append(s.Flujos, Flujo{Origen: o.Unmap(), Respuesta: r.Unmap(), Puerto: uint16(p)})
	}
	if len(s.Flujos) != n {
		return s, errors.New("the connections probe output is incomplete")
	}
	return s, nil
}

// conexion es una entrada de la tabla tal cual: la tupla de ida, la de vuelta y si el
// núcleo la da por completa (ASSURED: ha visto la respuesta al SYN y el ACK).
type conexion struct {
	proto                       uint8
	origen, destino             netip.Addr
	puertoDestino               uint16
	respuesta                   netip.Addr
	puertoRespuesta             uint16
	completa, conIda, conVuelta bool
}

// elegir se queda con las conexiones TCP completas en las que contestó otro distinto
// del que se pidió: las de un puerto publicado de un contenedor (Docker cambia el
// destino). Las de los servicios de la propia máquina no interesan.
func elegir(cs []conexion) []Flujo {
	var r []Flujo
	for _, c := range cs {
		if c.proto != 6 || !c.completa || !c.conIda || !c.conVuelta {
			continue
		}
		if c.respuesta == c.destino {
			continue
		}
		r = append(r, Flujo{Origen: c.origen.Unmap(), Respuesta: c.respuesta.Unmap(), Puerto: c.puertoRespuesta})
	}
	return r
}

// Lo que se usa de ctnetlink (linux/netfilter/nfnetlink_conntrack.h).
const (
	nlmsgError          = 2
	nlmsgDone           = 3
	nfnlSubsysCtnetlink = 1
	ctaTuplaIda         = 1
	ctaTuplaVuelta      = 2
	ctaEstado           = 3
	ctaTuplaIP          = 1
	ctaTuplaProto       = 2
	ctaIPv4Origen       = 1
	ctaIPv4Destino      = 2
	ctaIPv6Origen       = 3
	ctaIPv6Destino      = 4
	ctaProtoNum         = 1
	ctaProtoOrigen      = 2
	ctaProtoDestino     = 3
	ipsAssured          = 1 << 2
	nlaTipo             = 0x3fff
)

var errMalformado = errors.New("malformed netlink message")

func alinear(n int) int { return (n + 3) &^ 3 }

// parsearMensajes lee los mensajes de una respuesta de netlink (cabeceras en el orden
// de la máquina) y añade las conexiones a cs. fin: llegó el NLMSG_DONE o un error.
func parsearMensajes(b []byte, cs []conexion) (_ []conexion, fin bool, err error) {
	for len(b) >= 16 {
		l := int(binary.NativeEndian.Uint32(b[0:4]))
		t := binary.NativeEndian.Uint16(b[4:6])
		if l < 16 || l > len(b) {
			return cs, true, errMalformado
		}
		cuerpo := b[16:l]
		switch {
		case t == nlmsgDone:
			return cs, true, nil
		case t == nlmsgError:
			if len(cuerpo) >= 4 {
				if e := int32(binary.NativeEndian.Uint32(cuerpo[:4])); e != 0 {
					return cs, true, fmt.Errorf("netlink error %d", -e)
				}
			}
			return cs, true, nil
		case t>>8 == nfnlSubsysCtnetlink && len(cuerpo) >= 4:
			if c, ok := parsearConexion(cuerpo[4:]); ok {
				cs = append(cs, c)
			}
		}
		if alinear(l) >= len(b) {
			break
		}
		b = b[alinear(l):]
	}
	return cs, false, nil
}

// atributos recorre los atributos de netlink de b.
func atributos(b []byte, f func(tipo uint16, v []byte)) bool {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		t := binary.NativeEndian.Uint16(b[2:4]) & nlaTipo
		if l < 4 || l > len(b) {
			return false
		}
		f(t, b[4:l])
		if alinear(l) >= len(b) {
			return true
		}
		b = b[alinear(l):]
	}
	return true
}

type tupla struct {
	origen, destino netip.Addr
	proto           uint8
	pOrigen, pDest  uint16
	ok              bool
}

func parsearTupla(b []byte) tupla {
	var t tupla
	t.ok = atributos(b, func(tipo uint16, v []byte) {
		switch tipo {
		case ctaTuplaIP:
			atributos(v, func(tipo uint16, v []byte) {
				a, ok := netip.AddrFromSlice(v)
				if !ok || (len(v) != 4 && len(v) != 16) {
					return
				}
				switch tipo {
				case ctaIPv4Origen, ctaIPv6Origen:
					t.origen = a
				case ctaIPv4Destino, ctaIPv6Destino:
					t.destino = a
				}
			})
		case ctaTuplaProto:
			atributos(v, func(tipo uint16, v []byte) {
				switch {
				case tipo == ctaProtoNum && len(v) >= 1:
					t.proto = v[0]
				case tipo == ctaProtoOrigen && len(v) >= 2:
					t.pOrigen = binary.BigEndian.Uint16(v)
				case tipo == ctaProtoDestino && len(v) >= 2:
					t.pDest = binary.BigEndian.Uint16(v)
				}
			})
		}
	})
	return t
}

func parsearConexion(b []byte) (conexion, bool) {
	var c conexion
	var ida, vuelta tupla
	ok := atributos(b, func(tipo uint16, v []byte) {
		switch tipo {
		case ctaTuplaIda:
			ida = parsearTupla(v)
		case ctaTuplaVuelta:
			vuelta = parsearTupla(v)
		case ctaEstado:
			if len(v) >= 4 {
				c.completa = binary.BigEndian.Uint32(v)&ipsAssured != 0
			}
		}
	})
	if !ok || !ida.ok || !vuelta.ok {
		return c, false
	}
	c.proto, c.origen, c.destino, c.puertoDestino = ida.proto, ida.origen, ida.destino, ida.pDest
	c.respuesta, c.puertoRespuesta = vuelta.origen, vuelta.pOrigen
	c.conIda, c.conVuelta = ida.origen.IsValid() && ida.destino.IsValid(), vuelta.origen.IsValid()
	return c, true
}

// parsearProc lee /proc/net/nf_conntrack: la primera tanda de src=, dst=, sport= y
// dport= es la ida; la segunda, la vuelta; [ASSURED], completa.
func parsearProc(r io.Reader) ([]conexion, error) {
	var cs []conexion
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 1<<16)
	for sc.Scan() {
		campos := strings.Fields(sc.Text())
		if len(campos) < 4 || campos[2] != "tcp" {
			continue
		}
		c := conexion{proto: 6}
		srcs, dsts, sports, dports := 0, 0, 0, 0
		for _, x := range campos[3:] {
			if x == "[ASSURED]" {
				c.completa = true
				continue
			}
			k, v, ok := strings.Cut(x, "=")
			if !ok {
				continue
			}
			switch k {
			case "src":
				a, err := netip.ParseAddr(v)
				if err == nil {
					if srcs == 0 {
						c.origen = a
					} else if srcs == 1 {
						c.respuesta = a
					}
				}
				srcs++
			case "dst":
				a, err := netip.ParseAddr(v)
				if err == nil && dsts == 0 {
					c.destino = a
				}
				dsts++
			case "sport":
				p, err := strconv.ParseUint(v, 10, 16)
				if err == nil && sports == 1 {
					c.puertoRespuesta = uint16(p)
				}
				sports++
			case "dport":
				p, err := strconv.ParseUint(v, 10, 16)
				if err == nil && dports == 0 {
					c.puertoDestino = uint16(p)
				}
				dports++
			}
		}
		c.conIda = c.origen.IsValid() && c.destino.IsValid()
		c.conVuelta = c.respuesta.IsValid() && srcs >= 2
		cs = append(cs, c)
	}
	return cs, sc.Err()
}

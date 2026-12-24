// SPDX-License-Identifier: AGPL-3.0-only

package conexiones

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// atr es un atributo de netlink (cabecera en el orden de la máquina, con relleno).
func atr(tipo uint16, v []byte) []byte {
	b := make([]byte, 4, alinear(4+len(v)))
	binary.NativeEndian.PutUint16(b[0:], uint16(4+len(v)))
	binary.NativeEndian.PutUint16(b[2:], tipo)
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func anidado(tipo uint16, hijos ...[]byte) []byte {
	return atr(tipo|0x8000, bytes.Join(hijos, nil))
}

func be16(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }
func be32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

func tuplaNL(o, d string, sport, dport uint16) []byte {
	a, b := netip.MustParseAddr(o), netip.MustParseAddr(d)
	to, td := uint16(ctaIPv4Origen), uint16(ctaIPv4Destino)
	if a.Is6() {
		to, td = ctaIPv6Origen, ctaIPv6Destino
	}
	return bytes.Join([][]byte{
		anidado(ctaTuplaIP, atr(to, a.AsSlice()), atr(td, b.AsSlice())),
		anidado(ctaTuplaProto, atr(ctaProtoNum, []byte{6}), atr(ctaProtoOrigen, be16(sport)), atr(ctaProtoDestino, be16(dport))),
	}, nil)
}

func mensaje(tipo uint16, cuerpo []byte) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[0:], uint32(16+len(cuerpo)))
	binary.NativeEndian.PutUint16(b[4:], tipo)
	return append(b, cuerpo...)
}

func conexionNL(o, d string, sport, dport uint16, r string, rport uint16, estado uint32) []byte {
	cuerpo := append([]byte{2, 0, 0, 0}, bytes.Join([][]byte{
		anidado(ctaTuplaIda, tuplaNL(o, d, sport, dport)),
		anidado(ctaTuplaVuelta, tuplaNL(r, o, rport, sport)),
		atr(ctaEstado, be32(estado)),
	}, nil)...)
	return mensaje(nfnlSubsysCtnetlink<<8, cuerpo)
}

func TestNetlinkSoloLasCompletasDeUnContenedor(t *testing.T) {
	var b []byte
	// La de verdad: de fuera al 2222 publicado, contestó la trampa (172.18.0.3:22).
	b = append(b, conexionNL("203.0.113.7", "10.0.0.4", 51234, 2222, "172.18.0.3", 22, ipsAssured|0x2)...)
	// Un SYN sin respuesta (el que falsea la IP): sin ASSURED.
	b = append(b, conexionNL("198.51.100.9", "10.0.0.4", 4444, 2222, "172.18.0.3", 22, 0x8)...)
	// Un servicio de la propia máquina (SSH de verdad): contesta el mismo destino.
	b = append(b, conexionNL("192.0.2.5", "10.0.0.4", 5555, 22, "10.0.0.4", 22, ipsAssured)...)
	// IPv6.
	b = append(b, conexionNL("2001:db8::7", "2001:db8::4", 6000, 2222, "fd00::3", 22, ipsAssured)...)
	b = append(b, mensaje(nlmsgDone, []byte{0, 0, 0, 0})...)
	cs, fin, err := parsearMensajes(b, nil)
	if err != nil || !fin {
		t.Fatalf("fin=%v err=%v", fin, err)
	}
	got := elegir(cs)
	want := []Flujo{
		{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("172.18.0.3"), 22},
		{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("fd00::3"), 22},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("flujos = %v, quería %v", got, want)
	}
}

func TestNetlinkError(t *testing.T) {
	e := make([]byte, 4)
	binary.NativeEndian.PutUint32(e, uint32(0xffffffff)) // -1: EPERM
	if _, _, err := parsearMensajes(mensaje(nlmsgError, append(e, make([]byte, 16)...)), nil); err == nil {
		t.Fatal("un EPERM de netlink tenía que ser error")
	}
	if _, _, err := parsearMensajes([]byte{200, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, nil); err == nil {
		t.Fatal("un mensaje más largo que lo leído tenía que ser error")
	}
}

func TestProc(t *testing.T) {
	tabla := `ipv4     2 tcp      6 117 TIME_WAIT src=203.0.113.7 dst=10.0.0.4 sport=51234 dport=2222 src=172.18.0.3 dst=203.0.113.7 sport=22 dport=51234 [ASSURED] mark=0 zone=0 use=2
ipv4     2 tcp      6 55 SYN_RECV src=198.51.100.9 dst=10.0.0.4 sport=4444 dport=2222 src=172.18.0.3 dst=198.51.100.9 sport=22 dport=4444 mark=0 zone=0 use=2
ipv4     2 udp      17 20 src=198.51.100.9 dst=10.0.0.4 sport=53 dport=53 src=172.18.0.4 dst=198.51.100.9 sport=53 dport=53 [ASSURED] mark=0 use=2
ipv4     2 tcp      6 431999 ESTABLISHED src=192.0.2.5 dst=10.0.0.4 sport=5555 dport=22 src=10.0.0.4 dst=192.0.2.5 sport=22 dport=5555 [ASSURED] mark=0 use=1
`
	cs, err := parsearProc(strings.NewReader(tabla))
	if err != nil {
		t.Fatal(err)
	}
	got := elegir(cs)
	if len(got) != 1 || got[0] != (Flujo{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("172.18.0.3"), 22}) {
		t.Fatalf("flujos = %v", got)
	}
}

func TestSalidaDeLaSonda(t *testing.T) {
	f := []Flujo{
		{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("172.18.0.3"), 22},
		{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("172.18.0.3"), 22},
		{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("fd00::3"), 80},
	}
	var b bytes.Buffer
	Escribir(&b, "netlink", f)
	s, err := Leer(b.String())
	if err != nil {
		t.Fatal(err)
	}
	if s.Via != "netlink" || s.Cortada || len(s.Flujos) != 2 || s.Flujos[1] != f[2] {
		t.Fatalf("salida = %+v", s)
	}
	// Sin la línea de cierre (cortada por el tope de lectura), no vale.
	medio := strings.Join(strings.Split(b.String(), "\n")[:2], "\n")
	if _, err := Leer(medio); err == nil {
		t.Fatal("una salida sin cierre tenía que rechazarse")
	}
	// Con más líneas de las que dice el cierre, tampoco.
	if _, err := Leer(strings.Replace(b.String(), "fin 2", "fin 1", 1)); err == nil {
		t.Fatal("una salida que no cuadra con su cierre tenía que rechazarse")
	}
}

func TestSalidaConTope(t *testing.T) {
	var f []Flujo
	for i := 0; i < MaxFlujos+5; i++ {
		f = append(f, Flujo{netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), netip.MustParseAddr("172.18.0.3"), 22})
	}
	var b bytes.Buffer
	Escribir(&b, "proc", f)
	s, err := Leer(b.String())
	if err != nil {
		t.Fatal(err)
	}
	if !s.Cortada || len(s.Flujos) != MaxFlujos {
		t.Fatalf("cortada=%v n=%d", s.Cortada, len(s.Flujos))
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

package captura

import (
	"encoding/base64"
	"net"
	"testing"
)

func trama(src net.HardwareAddr, tipo uint16, arpEmisor net.HardwareAddr, ip ...byte) []byte {
	t := make([]byte, 60)
	copy(t[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(t[6:12], src)
	t[12], t[13] = byte(tipo>>8), byte(tipo)
	if len(ip) == 0 {
		ip = []byte{192, 168, 1, 50}
	}
	switch tipo {
	case tipoARP:
		t[14], t[15], t[16], t[17], t[18], t[19] = 0, 1, 0x08, 0x00, 6, 4
		copy(t[22:28], arpEmisor)
		copy(t[28:32], ip)
	case tipoIPv4:
		t[14] = 0x45
		copy(t[26:30], ip)
	}
	return t
}

func TestTramaPermitida(t *testing.T) {
	mia := net.HardwareAddr{2, 0x42, 0xac, 0x1f, 0xc9, 7}
	otra := net.HardwareAddr{2, 0x42, 0xac, 0x1f, 0xc9, 8}
	oscuras, err := RedesOscuras("10.20.30.0/28")
	if err != nil {
		t.Fatal(err)
	}
	o := Origenes{Propias: [][4]byte{{192, 168, 1, 50}}, Oscuras: oscuras, Pasarela: [4]byte{192, 168, 1, 1}}
	casos := []struct {
		nombre string
		t      []byte
		vale   bool
	}{
		{"IPv4 suya", trama(mia, tipoIPv4, nil), true},
		{"ARP suyo", trama(mia, tipoARP, mia), true},
		{"MAC de otro (suplantar)", trama(otra, tipoIPv4, nil), false},
		{"ARP envenenando con otra MAC", trama(mia, tipoARP, otra), false},
		{"IPv6 no", trama(mia, 0x86dd, nil), false},
		{"corta", trama(mia, tipoIPv4, nil)[:20], false},
		{"gigante", append(trama(mia, tipoIPv4, nil), make([]byte, 2000)...), false},
		// C18 (auditoría 2026-11-27): su MAC pero la IP de otro.
		{"ARP diciendo ser la pasarela", trama(mia, tipoARP, mia, 192, 168, 1, 1), false},
		{"ARP con la IP de otro equipo", trama(mia, tipoARP, mia, 192, 168, 1, 77), false},
		{"IPv4 con origen falso", trama(mia, tipoIPv4, nil, 192, 168, 1, 77), false},
		{"ARP de una IP oscura de la darknet", trama(mia, tipoARP, mia, 10, 20, 30, 5), true},
		{"IPv4 desde una IP oscura", trama(mia, tipoIPv4, nil, 10, 20, 30, 5), true},
		{"fuera de las oscuras", trama(mia, tipoIPv4, nil, 10, 20, 30, 16), false},
	}
	for _, c := range casos {
		if err := TramaPermitida(c.t, mia, o); (err == nil) != c.vale {
			t.Errorf("%s: err=%v, quería vale=%v", c.nombre, err, c.vale)
		}
	}
	// Una pasarela dentro de las oscuras tampoco vale.
	o.Pasarela = [4]byte{10, 20, 30, 1}
	if TramaPermitida(trama(mia, tipoARP, mia, 10, 20, 30, 1), mia, o) == nil {
		t.Error("la pasarela, aunque caiga en una red oscura")
	}
}

func TestPasarelaDeRutas(t *testing.T) {
	tabla := "Iface\tDestination\tGateway \tFlags\n" +
		"eth0\t0000A8C0\t00000000\t0001\n" +
		"eth0\t00000000\t0101A8C0\t0003\n"
	if g := pasarelaDeRutas(tabla); g != [4]byte{192, 168, 1, 1} {
		t.Fatalf("pasarela: %v", g)
	}
	if g := pasarelaDeRutas("Iface\n"); g != ([4]byte{}) {
		t.Fatalf("sin ruta por defecto: %v", g)
	}
	if _, err := RedesOscuras("10.0.0.0/8, fe80::/64"); err == nil {
		t.Fatal("solo IPv4")
	}
}

func TestDecodificarBPF(t *testing.T) {
	if _, err := DecodificarBPF(base64.StdEncoding.EncodeToString(make([]byte, 16))); err != nil {
		t.Fatal(err)
	}
	for _, malo := range []string{"", "no-base64!", base64.StdEncoding.EncodeToString(make([]byte, 7)), base64.StdEncoding.EncodeToString(make([]byte, 8*513))} {
		if _, err := DecodificarBPF(malo); err == nil {
			t.Errorf("%q: quería error", malo)
		}
	}
}

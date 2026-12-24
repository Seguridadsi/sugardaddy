// SPDX-License-Identifier: AGPL-3.0-only

package cortafuegos

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestReglasSimulador(t *testing.T) {
	r, err := ReglasSimulador([]int{2222, 8080}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{
		"table inet sugardaddy_simulador\ndelete table inet sugardaddy_simulador\ntable inet sugardaddy_simulador {",
		"type filter hook prerouting priority -150; policy accept;",
		`iifname != "sd-simul0" return`,
		"ct state established,related accept",
		"fib daddr type local tcp dport { 2222, 8080 } accept",
		"ip daddr @alcance accept",
		"ip daddr @rele tcp dport 443 accept",
		`counter name "descartados" drop`,
	} {
		if !strings.Contains(r, x) {
			t.Fatalf("falta %q en\n%s", x, r)
		}
	}
	if strings.Contains(r, "elements") {
		t.Fatal("sin alcance ni relé, los conjuntos van vacíos")
	}
	r, err = ReglasSimulador([]int{22}, []netip.Prefix{netip.MustParsePrefix("10.1.2.3/24")}, nil)
	if err != nil || !strings.Contains(r, "elements = { 10.1.2.0/24 }") {
		t.Fatalf("%v\n%s", err, r)
	}
	// Baliza: sin puertos de trampa, solo el relé. No va la regla de puertos locales.
	r, err = ReglasSimulador(nil, nil, []netip.Addr{netip.MustParseAddr("20.1.2.3")})
	if err != nil || !strings.Contains(r, "set rele {\n\t\ttype ipv4_addr\n\t\telements = { 20.1.2.3 }") ||
		strings.Contains(r, "fib daddr type local") {
		t.Fatalf("relé sin puertos: %v\n%s", err, r)
	}
	for _, mal := range []struct {
		p []int
		a []netip.Prefix
		r []netip.Addr
	}{
		{nil, nil, nil},
		{[]int{0}, nil, nil},
		{[]int{70000}, nil, nil},
		{[]int{22}, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}, nil},
		{[]int{22}, []netip.Prefix{netip.MustParsePrefix("fd00::/120")}, nil},
		{nil, nil, []netip.Addr{netip.MustParseAddr("fd00::1")}},
	} {
		if _, err := ReglasSimulador(mal.p, mal.a, mal.r); err == nil {
			t.Fatalf("%v %v %v: se acepta", mal.p, mal.a, mal.r)
		}
	}
}

// nftSimulado: una tabla que existe o no, y las órdenes que llegan.
type nftSimulado struct {
	tabla   bool
	ordenes []string
	entrada string
}

func (n *nftSimulado) ejecutar(_ context.Context, entrada, orden string, args ...string) (string, error) {
	o := orden + " " + strings.Join(args, " ")
	n.ordenes = append(n.ordenes, o)
	switch {
	case o == "nft -f -":
		n.entrada, n.tabla = entrada, true
		return "", nil
	case strings.HasPrefix(o, "nft list counter"):
		if !n.tabla {
			return "", errors.New("No such file or directory")
		}
		return "table inet sugardaddy_simulador {\n\tcounter descartados {\n\t\tpackets 7 bytes 420\n\t}\n}\n", nil
	case strings.HasPrefix(o, "nft list table"):
		if !n.tabla {
			return "", errors.New("No such file or directory")
		}
		return "table inet sugardaddy_simulador {}", nil
	case o == "nft delete table inet sugardaddy_simulador":
		n.tabla = false
		return "", nil
	}
	return "", errors.New("orden inesperada: " + o)
}

func TestAplicarYQuitarSimulador(t *testing.T) {
	n := &nftSimulado{}
	if r := AplicarSimulador(context.Background(), n.ejecutar, []int{2222}, nil, nil); r.Estado != Aplicada || !n.tabla ||
		!strings.Contains(n.entrada, "tcp dport { 2222 }") {
		t.Fatalf("%+v %v", r, n.ordenes)
	}
	r := QuitarSimulador(context.Background(), n.ejecutar)
	if r.Estado != Aplicada || n.tabla || !strings.Contains(r.Detalle, "dropped 7 packets") {
		t.Fatalf("%+v", r)
	}
	// Sin tabla: nada que quitar, y no es un error.
	n.ordenes = nil
	if r := QuitarSimulador(context.Background(), n.ejecutar); r.Estado != Aplicada || strings.Contains(strings.Join(n.ordenes, ";"), "delete") {
		t.Fatalf("%+v %v", r, n.ordenes)
	}
	// Puertos que no valen: ni se llama a nft.
	n.ordenes = nil
	if r := AplicarSimulador(context.Background(), n.ejecutar, nil, nil, nil); r.Estado != ConError || len(n.ordenes) != 0 {
		t.Fatalf("%+v %v", r, n.ordenes)
	}
}

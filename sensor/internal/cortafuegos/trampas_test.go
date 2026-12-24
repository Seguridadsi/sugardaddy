// SPDX-License-Identifier: AGPL-3.0-only

package cortafuegos

import (
	"context"
	"strings"
	"testing"
)

func TestTrampasPrimeraVezYRepaso(t *testing.T) {
	s := nuevoSimulado()
	s.conDocker("iptables-nft")
	s.conDocker("ip6tables-nft")
	s.tabla("iptables-nft")["INPUT"] = []string{"-j ufw-before-input"}
	r := AplicarTrampas(context.Background(), s.ejecutar)
	if r.Estado != Aplicada {
		t.Fatalf("%+v", r)
	}
	for _, tab := range []string{"iptables-nft", "ip6tables-nft"} {
		in := s.tabla(tab)["INPUT"]
		if len(in) == 0 || in[0] != "-i sd-trampas+ -j SD-TRAMPAS" {
			t.Fatalf("%s INPUT: %v", tab, in)
		}
		c := s.tabla(tab)[CadenaTrampas]
		if len(c) != 2 || !strings.Contains(c[0], "ESTABLISHED,RELATED -j RETURN") || c[1] != "-j DROP" {
			t.Fatalf("%s %v", tab, c)
		}
	}
	if s.tabla("iptables-nft")["INPUT"][1] != "-j ufw-before-input" {
		t.Fatal("the rest of INPUT is untouched")
	}
	// ZS-8/ZS-9: lo que sale de un puente de trampas hacia otra interfaz, en DOCKER-USER.
	for _, tab := range []string{"iptables-nft", "ip6tables-nft"} {
		du := s.tabla(tab)["DOCKER-USER"]
		if len(du) != 1 || du[0] != "-i sd-trampas+ -j SD-TRAMPAS-SALIDA" {
			t.Fatalf("%s DOCKER-USER: %v", tab, du)
		}
		c := s.tabla(tab)[CadenaTrampasSalida]
		if len(c) != 3 || !strings.Contains(c[0], "RELATED,ESTABLISHED -j RETURN") ||
			c[1] != "-p tcp -j REJECT --reject-with tcp-reset" || !strings.HasPrefix(c[2], "-j REJECT --reject-with icmp") {
			t.Fatalf("%s %v", tab, c)
		}
		if f := s.tabla(tab)["FORWARD"]; len(f) != 2 {
			t.Fatalf("FORWARD itself is untouched when Docker has DOCKER-USER: %v", f)
		}
	}
	if c := s.tabla("ip6tables-nft")[CadenaTrampasSalida]; c[2] != "-j REJECT --reject-with icmp6-port-unreachable" {
		t.Fatalf("IPv6 rejects with ICMPv6: %v", c)
	}
	// Repaso: nada cambia, ni un restore.
	s.ordenes = nil
	if r := AplicarTrampas(context.Background(), s.ejecutar); r.Estado != Aplicada {
		t.Fatalf("%+v", r)
	}
	for _, o := range s.ordenes {
		if strings.Contains(o, "restore") || strings.Contains(o, " -I ") || strings.Contains(o, " -D ") {
			t.Fatalf("already in place, but: %v", s.ordenes)
		}
	}
	if n := len(s.tabla("iptables-nft")["INPUT"]); n != 2 {
		t.Fatalf("one jump only: %v", s.tabla("iptables-nft")["INPUT"])
	}
}

// En DOCKER-USER también va el salto de la consola (SD-CONSOLA), que quiere el primer
// puesto: el de las trampas no se lo disputa en cada repaso.
func TestTrampasSalidaConviveConLaConsola(t *testing.T) {
	s := nuevoSimulado()
	s.conDocker("iptables-nft", "-p tcp -m conntrack --ctstate DNAT -j SD-CONSOLA")
	if r := AplicarTrampas(context.Background(), s.ejecutar); r.Estado != Aplicada {
		t.Fatalf("%+v", r)
	}
	du := s.tabla("iptables-nft")["DOCKER-USER"]
	if len(du) != 2 || du[0] != "-i sd-trampas+ -j SD-TRAMPAS-SALIDA" {
		t.Fatalf("%v", du)
	}
	// La consola vuelve a ponerse la primera; el repaso de las trampas la deja ahí.
	s.tabla("iptables-nft")["DOCKER-USER"] = []string{du[1], du[0]}
	s.ordenes = nil
	if r := AplicarTrampas(context.Background(), s.ejecutar); r.Estado != Aplicada {
		t.Fatalf("%+v", r)
	}
	for _, o := range s.ordenes {
		if strings.Contains(o, " -I ") || strings.Contains(o, " -D ") || strings.Contains(o, "restore") {
			t.Fatalf("already in place, but: %v", s.ordenes)
		}
	}
	// Dos saltos (una versión de antes que se repitió): se deja uno.
	s.tabla("iptables-nft")["DOCKER-USER"] = append(s.tabla("iptables-nft")["DOCKER-USER"], "-i sd-trampas+ -j SD-TRAMPAS-SALIDA")
	if r := AplicarTrampas(context.Background(), s.ejecutar); r.Estado != Aplicada {
		t.Fatalf("%+v", r)
	}
	n := 0
	for _, r := range s.tabla("iptables-nft")["DOCKER-USER"] {
		if strings.HasSuffix(r, "-j SD-TRAMPAS-SALIDA") {
			n++
		}
	}
	if n != 1 || len(s.tabla("iptables-nft")["DOCKER-USER"]) != 2 {
		t.Fatalf("%v", s.tabla("iptables-nft")["DOCKER-USER"])
	}
}

func TestTrampasSinDockerEnIptablesNiIPv6(t *testing.T) {
	s := nuevoSimulado()
	s.tabla("iptables-legacy")["INPUT"] = []string{}
	s.tabla("iptables-legacy")["FORWARD"] = []string{"-j ACCEPT"}
	r := AplicarTrampas(context.Background(), s.ejecutar)
	if r.Estado != Aplicada || s.tabla("iptables-legacy")["INPUT"][0] != "-i sd-trampas+ -j SD-TRAMPAS" {
		t.Fatalf("%+v %v", r, s.tablas)
	}
	// Sin DOCKER-USER (Docker con su propio nftables): el salto va en FORWARD, el primero.
	if f := s.tabla("iptables-legacy")["FORWARD"]; len(f) != 2 || f[0] != "-i sd-trampas+ -j SD-TRAMPAS-SALIDA" {
		t.Fatalf("FORWARD: %v", f)
	}
	if r := AplicarTrampas(context.Background(), nuevoSimulado().ejecutar); r.Estado != ConError {
		t.Fatalf("no iptables at all is an error: %+v", r)
	}
}

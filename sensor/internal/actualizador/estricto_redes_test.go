// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"reflect"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

func unido(redes map[string]docker.PuntoDeRed) docker.Contenedor {
	var c docker.Contenedor
	c.NetworkSettings.Networks = redes
	return c
}

// S-02 y S-01 (auditoría del 2026-11-24): los puentes de confianza son solo los de las
// redes de los servicios del nodo, y las IP propias de las trampas salen de su macvlan.
func TestRedesDelNodo(t *testing.T) {
	const (
		nodo    = "aaaaaaaaaaaa1111111111111111111111111111111111111111111111111111"
		interna = "bbbbbbbbbbbb2222222222222222222222222222222222222222222222222222"
		propia  = "cccccccccccc3333333333333333333333333333333333333333333333333333"
		trampas = "dddddddddddd4444444444444444444444444444444444444444444444444444"
		mezcla  = "eeeeeeeeeeee5555555555555555555555555555555555555555555555555555"
		porDef  = "ffffffffffff6666666666666666666666666666666666666666666666666666"
	)
	redes := map[string]docker.Red{
		nodo:    {Driver: "bridge"},
		interna: {Driver: "bridge", Options: map[string]string{docker.OpcionNombrePuente: "sd-interna"}},
		propia:  {Driver: "macvlan", Options: map[string]string{"parent": "eth0"}},
		trampas: {Driver: "bridge", Options: map[string]string{docker.OpcionNombrePuente: "sd-trampas0"}},
		mezcla:  {Driver: "bridge"},
		porDef:  {Driver: "bridge", Options: map[string]string{docker.OpcionNombrePuente: "docker0"}},
	}
	servicios := []docker.Contenedor{
		unido(map[string]docker.PuntoDeRed{"sugardaddy_nodo": {NetworkID: nodo}, "sugardaddy_interna": {NetworkID: interna}}),
		unido(map[string]docker.PuntoDeRed{"sugardaddy_nodo": {NetworkID: nodo}}),
		// El sensor unido a la red de las trampas: ese puente no es de confianza.
		unido(map[string]docker.PuntoDeRed{"trampas": {NetworkID: trampas}, "mezcla": {NetworkID: mezcla}}),
	}
	parada := docker.PuntoDeRed{NetworkID: propia}
	parada.IPAMConfig = &struct {
		IPv4Address string `json:"IPv4Address"`
		IPv6Address string `json:"IPv6Address"`
	}{IPv4Address: "192.168.1.241"}
	trampasL := []docker.Contenedor{
		unido(map[string]docker.PuntoDeRed{"propia": {NetworkID: propia, IPAddress: "192.168.1.240"}}),
		unido(map[string]docker.PuntoDeRed{"propia": parada}),
		unido(map[string]docker.PuntoDeRed{"aislada": {NetworkID: trampas, IPAddress: "172.30.0.5"}}),
		unido(map[string]docker.PuntoDeRed{"mezcla": {NetworkID: mezcla, IPAddress: "172.31.0.5"}}),
	}
	// Un contenedor ajeno en docker0 no cuenta: no es del nodo.
	puentes, propias := RedesDelNodo(servicios, trampasL, redes)
	if !reflect.DeepEqual(puentes, []string{"br-aaaaaaaaaaaa", "sd-interna"}) {
		t.Fatalf("puentes: %v", puentes)
	}
	if !reflect.DeepEqual(propias, []string{"192.168.1.240", "192.168.1.241"}) {
		t.Fatalf("propias: %v", propias)
	}
}

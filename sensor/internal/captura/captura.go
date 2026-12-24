// SPDX-License-Identifier: AGPL-3.0-only

// Package captura es el acompañante de captura de una trampa de enlace
// (docs/diseno/aislamiento-trampas.md §3). Corre con la imagen del sensor, en el
// espacio de red de la trampa, con NET_RAW y nada más: abre el enchufe crudo,
// engancha y candada el BPF que el sensor compila de red.capturar y le pasa las
// tramas a la trampa por un enchufe Unix abstracto (SOCK_SEQPACKET: una trama por
// mensaje), que solo existe en ese espacio de red. Lo que la trampa devuelve solo
// sale al segmento si es suyo: con su MAC de origen, ARP o IPv4, de tamaño de
// trama. Así la trampa no tiene NET_RAW ni es root, y tomada no puede leer más de
// lo que el filtro deja ni inyectar tramas ajenas en la red del cliente.
package captura

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Enlace es el nombre del enchufe abstracto (despliegue.EnlaceAcompanante).
const Enlace = "@sugardaddy-enlace"

// Tope de instrucciones de un BPF clásico (BPF_MAXINSNS).
const maxInsBPF = 512

// Instruccion es una del BPF clásico (linux/filter.h).
type Instruccion struct {
	Codigo uint16
	Jt, Jf uint8
	K      uint32
}

// DecodificarBPF: el formato de SD_RED_BPF (base64 de instrucciones de 8 bytes).
func DecodificarBPF(v string) ([]Instruccion, error) {
	bruto, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("the BPF is not base64: %w", err)
	}
	if len(bruto) == 0 || len(bruto)%8 != 0 || len(bruto)/8 > maxInsBPF {
		return nil, fmt.Errorf("the BPF is %d bytes long: it must be 1 to %d 8-byte instructions", len(bruto), maxInsBPF)
	}
	ins := make([]Instruccion, len(bruto)/8)
	for i := range ins {
		f := bruto[i*8:]
		ins[i] = Instruccion{binary.LittleEndian.Uint16(f), f[2], f[3], binary.LittleEndian.Uint32(f[4:])}
	}
	return ins, nil
}

// Tipos Ethernet que la trampa puede mandar.
const (
	tipoIPv4 = 0x0800
	tipoARP  = 0x0806
)

// Origenes son las IP de origen con las que la trampa puede mandar: las IPv4 de su
// interfaz (la trampa, sin NET_ADMIN, no las puede cambiar) y, en la darknet, sus redes
// oscuras. Nunca la de la puerta de enlace.
type Origenes struct {
	Propias  [][4]byte
	Oscuras  []*net.IPNet
	Pasarela [4]byte // 0.0.0.0: no se sabe
}

// Permite: ip es de la trampa y no es la puerta de enlace.
func (o Origenes) Permite(ip [4]byte) bool {
	if ip == ([4]byte{}) || ip == o.Pasarela {
		return false
	}
	for _, p := range o.Propias {
		if p == ip {
			return true
		}
	}
	for _, r := range o.Oscuras {
		if r.Contains(net.IP(ip[:])) {
			return true
		}
	}
	return false
}

// RedesOscuras lee la lista de redes oscuras de la darknet («10.0.0.0/24, …», la de
// SD_DARKNET_RANGOS): solo CIDR IPv4, como mucho 32.
func RedesOscuras(lista string) ([]*net.IPNet, error) {
	var rs []*net.IPNet
	for _, p := range strings.Split(lista, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		_, r, err := net.ParseCIDR(p)
		if err != nil || r.IP.To4() == nil || len(r.Mask) != 4 {
			return nil, fmt.Errorf("dark network not understood: %.32q", p)
		}
		if len(rs) == 32 {
			return nil, errors.New("at most 32 dark networks")
		}
		rs = append(rs, r)
	}
	return rs, nil
}

// TramaPermitida decide si una trama que manda la trampa sale al segmento: entre
// 42 y 1514 bytes (sin FCS), con la MAC de origen de la interfaz, IPv4 o ARP, y
// si es ARP, con esa misma MAC como emisora (nada de envenenar con otra). La IP de
// origen (la del emisor en ARP) tiene que ser una de las suyas (Origenes): con su MAC
// pero otra IP, la trampa envenenaría el ARP del segmento o suplantaría a otro equipo
// (C18, auditoría 2026-11-27).
func TramaPermitida(t []byte, mac net.HardwareAddr, o Origenes) error {
	if len(t) < 42 || len(t) > 1514 {
		return errors.New("frame size")
	}
	if len(mac) != 6 || string(t[6:12]) != string(mac) {
		return errors.New("source MAC is not the decoy's")
	}
	var origen [4]byte
	switch binary.BigEndian.Uint16(t[12:14]) {
	case tipoIPv4:
		// Cabecera IPv4: versión 4 y origen en 26:30.
		if t[14]>>4 != 4 {
			return errors.New("not IPv4")
		}
		copy(origen[:], t[26:30])
	case tipoARP:
		// ARP sobre Ethernet/IPv4: emisor en 22:28 y su IP en 28:32.
		if binary.BigEndian.Uint16(t[14:16]) != 1 || binary.BigEndian.Uint16(t[16:18]) != tipoIPv4 ||
			t[18] != 6 || t[19] != 4 || string(t[22:28]) != string(mac) {
			return errors.New("ARP sender is not the decoy's")
		}
		copy(origen[:], t[28:32])
	default:
		return errors.New("only IPv4 and ARP")
	}
	if !o.Permite(origen) {
		return errors.New("source IP is not the decoy's")
	}
	return nil
}

// interfazDeLaTrampa: la primera interfaz levantada que no es loopback, la que
// Docker da a la trampa en su espacio de red.
func interfazDeLaTrampa() (*net.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 && i.Flags&net.FlagUp != 0 && len(i.HardwareAddr) == 6 {
			return &i, nil
		}
	}
	return nil, errors.New("the decoy has no network interface")
}

// pasarelaDeRutas: la puerta de enlace de la ruta por defecto en /proc/net/route (en hex,
// en el orden de la máquina, que en amd64 y arm64 es little endian).
func pasarelaDeRutas(tabla string) [4]byte {
	for _, l := range strings.Split(tabla, "\n")[1:] {
		c := strings.Fields(l)
		if len(c) < 3 || c[1] != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(c[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		return [4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}
	}
	return [4]byte{}
}

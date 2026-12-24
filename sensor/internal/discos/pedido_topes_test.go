// SPDX-License-Identifier: AGPL-3.0-only

package discos

import (
	"fmt"
	"testing"
)

// El pedido llega de sd-motor (hasta 1 MiB) y el auxiliar es privilegiado: un pedido con
// decenas de miles de discos, cada uno un mkfs.ext4 en serie, lo tendría ocupado horas
// (revisión del 2026-12-05).
func TestPedidoConDemasiadosDiscos(t *testing.T) {
	p := Pedido{Datos: "/opt/sugardaddy/sensor", TamMb: 1024}
	for i := 0; i < MaxDiscosPorPedido+1; i++ {
		p.Montar = append(p.Montar, Montaje{ID: fmt.Sprintf("t%d", i)})
	}
	if err := p.Validar(); err == nil {
		t.Fatal("too many disks to mount were accepted")
	}
	q := Pedido{Datos: "/opt/sugardaddy/sensor"}
	for i := 0; i < MaxDiscosPorPedido*4+1; i++ {
		q.Retirar = append(q.Retirar, fmt.Sprintf("t%d", i))
	}
	if err := q.Validar(); err == nil {
		t.Fatal("too many disks to remove were accepted")
	}
	ok := Pedido{Datos: "/opt/sugardaddy/sensor", TamMb: 1024}
	for i := 0; i < 200; i++ {
		ok.Montar = append(ok.Montar, Montaje{ID: fmt.Sprintf("t%d", i), Escribibles: 2})
	}
	if err := ok.Validar(); err != nil {
		t.Fatal(err)
	}
}

// El tamaño también viene en el pedido: ni un disco de 64 GiB ni mil de 1 GiB repartidos
// con tamaño grande llenan la máquina con los metadatos de mkfs.
func TestPedidoConDiscosDesmedidos(t *testing.T) {
	grande := Pedido{Datos: "/opt/sugardaddy/sensor", TamMb: 64 << 10, Montar: []Montaje{{ID: "t1"}}}
	if err := grande.Validar(); err == nil {
		t.Fatal("a 64 GiB disk was accepted")
	}
	total := Pedido{Datos: "/opt/sugardaddy/sensor", TamMb: 8 << 10}
	for i := 0; i < 40; i++ {
		total.Montar = append(total.Montar, Montaje{ID: fmt.Sprintf("t%d", i)})
	}
	if err := total.Validar(); err == nil {
		t.Fatal("40 disks of 8 GiB were accepted")
	}
}

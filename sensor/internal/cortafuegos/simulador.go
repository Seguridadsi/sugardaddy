// SPDX-License-Identifier: AGPL-3.0-only

package cortafuegos

// El simulador de adversarios (docs/diseno/simulador.md) limitado también por la red: de su
// puente (sd-simul0) solo sale lo que va a un puerto de trampa publicado en la propia máquina
// y, cuando lo haya, al alcance aprobado (fase 4). Todo lo demás se tira y se cuenta.
//
// Una tabla nftables propia, en prerouting y antes del DNAT de Docker (prioridad -150 <
// dstnat): ahí el destino es aún el que pidió el simulador (su pasarela y el puerto
// publicado), vaya luego por FORWARD (el DNAT a la trampa) o por INPUT (docker-proxy). Con
// «fib daddr type local» vale cualquier dirección de la máquina: un puerto publicado en
// todas las direcciones lleva siempre a su trampa. Es independiente de iptables o del motor
// nftables de Docker: un drop en cualquier tabla con el gancho basta.
//
// sd-motor la pone (con el auxiliar «cortafuegos-simulador» de la imagen firmada del
// actualizador) al arrancar el simulador, y si no puede, no lo arranca; la quita al borrarlo.

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// TablaSimulador es la tabla nftables del simulador (familia inet).
const TablaSimulador = "sugardaddy_simulador"

// PuenteSimulador: el puente de la red del simulador (simulacion.Puente).
const PuenteSimulador = "sd-simul0"

// ReglasSimulador es la tabla entera, para «nft -f -»: la crea vacía, la borra y la escribe en
// la misma transacción, así que nunca queda a medias. alcance son los destinos IPv4 aprobados
// de la fase 4; rele son las IPv4 ya resueltas del relé de Sugardaddy, la única salida a
// internet, solo para la baliza (fase 4) y en el 443. Los dos pueden ir vacíos.
func ReglasSimulador(puertos []int, alcance []netip.Prefix, rele []netip.Addr) (string, error) {
	// La baliza (fase 4) no llama a ninguna trampa: solo sale al relé, así que puede ir sin
	// puertos. Las demás formas sí tienen puertos de trampa.
	if len(puertos) == 0 && len(rele) == 0 {
		return "", fmt.Errorf("the simulator needs at least one decoy port or the relay")
	}
	ps := make([]string, len(puertos))
	for i, p := range puertos {
		if p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port %d", p)
		}
		ps[i] = strconv.Itoa(p)
	}
	var as []string
	for _, a := range alcance {
		if !a.Addr().Is4() || a.Bits() < 24 {
			return "", fmt.Errorf("scope %s is not an IPv4 range of at most /24", a)
		}
		as = append(as, a.Masked().String())
	}
	var rs []string
	for _, a := range rele {
		if !a.Is4() {
			return "", fmt.Errorf("relay address %s is not IPv4", a)
		}
		rs = append(rs, a.String())
	}
	t := "inet " + TablaSimulador
	var b strings.Builder
	fmt.Fprintf(&b, "table %s\ndelete table %s\ntable %s {\n", t, t, t)
	b.WriteString("\tcounter descartados { }\n")
	b.WriteString("\tset alcance {\n\t\ttype ipv4_addr\n\t\tflags interval\n")
	if len(as) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(as, ", "))
	}
	b.WriteString("\t}\n")
	b.WriteString("\tset rele {\n\t\ttype ipv4_addr\n")
	if len(rs) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(rs, ", "))
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain entrada {\n\t\ttype filter hook prerouting priority -150; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname != %q return\n", PuenteSimulador)
	b.WriteString("\t\tct state established,related accept\n")
	if len(ps) > 0 {
		fmt.Fprintf(&b, "\t\tfib daddr type local tcp dport { %s } accept\n", strings.Join(ps, ", "))
	}
	b.WriteString("\t\tip daddr @alcance accept\n")
	b.WriteString("\t\tip daddr @rele tcp dport 443 accept\n")
	b.WriteString("\t\tcounter name \"descartados\" drop\n")
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// AplicarSimulador deja la tabla del simulador con esos puertos, ese alcance y ese relé.
func AplicarSimulador(ctx context.Context, ej Ejecutor, puertos []int, alcance []netip.Prefix, rele []netip.Addr) Resultado {
	reglas, err := ReglasSimulador(puertos, alcance, rele)
	if err != nil {
		return Resultado{ConError, err.Error()}
	}
	if _, err := ej(ctx, reglas, "nft", "-f", "-"); err != nil {
		return Resultado{ConError, "nftables: " + err.Error()}
	}
	return Resultado{Aplicada, fmt.Sprintf("simulator limited to decoy ports %v", puertos)}
}

// QuitarSimulador borra la tabla y dice cuántos paquetes tiró. Sin tabla, nada que quitar.
func QuitarSimulador(ctx context.Context, ej Ejecutor) Resultado {
	s, err := ej(ctx, "", "nft", "list", "counter", "inet", TablaSimulador, "descartados")
	if err != nil {
		if _, e := ej(ctx, "", "nft", "list", "table", "inet", TablaSimulador); e != nil {
			return Resultado{Aplicada, "no simulator rules"}
		}
	}
	if _, err := ej(ctx, "", "nft", "delete", "table", "inet", TablaSimulador); err != nil {
		return Resultado{ConError, "nftables: " + err.Error()}
	}
	return Resultado{Aplicada, "simulator rules removed; dropped " + paquetes(s) + " packets"}
}

// paquetes: el número de «packets N» de un contador listado por nft ("?" si no está).
func paquetes(s string) string {
	c := strings.Fields(s)
	for i := 0; i+1 < len(c); i++ {
		if c[i] == "packets" {
			return c[i+1]
		}
	}
	return "?"
}

// SPDX-License-Identifier: AGPL-3.0-only

package cortafuegos

// SEN-5 (docs/seguridad/2026-11-08/sensor.md; docs/diseno/aislamiento-trampas.md §4b):
// una trampa tomada no puede llegar a los servicios de la máquina (su SSH, la consola,
// lo que escuche en 0.0.0.0) por la pasarela de su puente.
//
// Lo que va de un contenedor a la propia máquina no pasa por FORWARD ni, por tanto,
// por DOCKER-USER: entra por INPUT. Los puentes de las trampas tienen nombre fijo
// (sd-trampas0, sd-trampas1: com.docker.network.bridge.name), así que en INPUT un
// salto «-i sd-trampas+» a la cadena propia SD-TRAMPAS deja pasar solo las
// respuestas (ESTABLISHED,RELATED) y tira el resto. No hay DHCP. Los puertos
// publicados de las trampas no pasan por aquí (van por FORWARD).
//
// ZS-8 y ZS-9 (V27, V28; auditoría 2026-11-27): quitar el NAT no quita el reenvío. Lo
// que una trampa abre hacia otra interfaz (un equipo de la LAN, el DNS de la empresa)
// pasa por FORWARD con su origen 172.x, y el DNS de Docker (127.0.0.11) reenvía las
// consultas que no son de sus contenedores desde el espacio de red de la trampa: van
// por el mismo camino. Por eso, en DOCKER-USER (o en FORWARD si Docker no la tiene),
// «-i sd-trampas+» salta a SD-TRAMPAS-SALIDA: pasan las respuestas (los puertos
// publicados, que entran por DNAT y salen como ESTABLISHED) y lo nuevo se rechaza en
// el acto (un RST o un ICMP: la trampa no se queda esperando). Las redes de trampas no
// pueden ser internas: una red interna no publica puertos. sd-motor, además, les pone
// un DNS que no existe (intermediario.DNSInerte), para que el DNS de Docker tampoco
// pregunte desde la propia máquina cuando su resolvedor es local.
//
// gateway_mode_ipv4=isolated (Docker ≥ 28) no sirve aquí: Docker solo lo admite en
// redes internas, que no publican puertos (comprobado con Docker 29).

import (
	"context"
	"strings"
)

// CadenaTrampas es la cadena propia de SEN-5, en IPv4 y, si la hay, en IPv6.
const CadenaTrampas = "SD-TRAMPAS"

// CadenaTrampasSalida es la cadena propia de ZS-8/ZS-9, la de lo que sale de las trampas.
const CadenaTrampasSalida = "SD-TRAMPAS-SALIDA"

// PrefijoPuenteTrampas: los puentes de las redes de trampas se llaman así más un número.
const PrefijoPuenteTrampas = "sd-trampas"

// RestoreTrampas rehace SD-TRAMPAS de golpe.
func RestoreTrampas() string {
	return "*filter\n:" + CadenaTrampas + " - [0:0]\n" +
		"-A " + CadenaTrampas + " -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n" +
		"-A " + CadenaTrampas + " -j DROP\nCOMMIT\n"
}

// RestoreTrampasSalida rehace SD-TRAMPAS-SALIDA de golpe. Escrita como la enseña
// «iptables -S» (estados en su orden, el ICMP de cada familia), para que el repaso la
// reconozca y no la rehaga.
func RestoreTrampasSalida(ipv6 bool) string {
	icmp := "icmp-port-unreachable"
	if ipv6 {
		icmp = "icmp6-port-unreachable"
	}
	return "*filter\n:" + CadenaTrampasSalida + " - [0:0]\n" +
		"-A " + CadenaTrampasSalida + " -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n" +
		"-A " + CadenaTrampasSalida + " -p tcp -j REJECT --reject-with tcp-reset\n" +
		"-A " + CadenaTrampasSalida + " -j REJECT --reject-with " + icmp + "\nCOMMIT\n"
}

// SaltoTrampasSalida es la regla de DOCKER-USER (o FORWARD): lo que entra por un puente
// de trampas para salir por otra interfaz.
func SaltoTrampasSalida() []string {
	return []string{"-i", PrefijoPuenteTrampas + "+", "-j", CadenaTrampasSalida}
}

// SaltoTrampas es la regla de INPUT: lo que entra por un puente de trampas.
func SaltoTrampas() []string {
	return []string{"-i", PrefijoPuenteTrampas + "+", "-j", CadenaTrampas}
}

// motorEntrada: el motor en el que poner la regla de INPUT. El de Docker si lo usa;
// si no (Docker con su motor nftables propio), el primero que tenga INPUT. Una regla
// DROP en cualquier tabla con el gancho de entrada basta para tirar el paquete.
func motorEntrada(ctx context.Context, ej Ejecutor) (string, bool) {
	if m, ok := motorDocker(ctx, ej); ok {
		return m, true
	}
	for _, m := range []string{"nft", "legacy"} {
		if _, err := ej(ctx, "", "iptables-"+m, "-w", "-t", "filter", "-S", "INPUT"); err == nil {
			return m, true
		}
	}
	return "", false
}

// AplicarTrampas deja la regla de SEN-5. Idempotente: con todo ya puesto, no cambia nada.
func AplicarTrampas(ctx context.Context, ej Ejecutor) Resultado {
	motor, ok := motorEntrada(ctx, ej)
	if !ok {
		return Resultado{ConError, "no iptables on this machine: decoys can reach the machine's services through their bridge gateway"}
	}
	f4, f6 := familias(motor)
	var detalle []string
	for _, f := range []familia{f4, f6} {
		if _, err := ej(ctx, "", f.tabla, "-w", "-t", "filter", "-S", "INPUT"); err != nil {
			if !f.ipv6 {
				return Resultado{ConError, "IPv4: " + err.Error()}
			}
			continue // sin IPv6 en la máquina, no hay nada que proteger por ahí
		}
		if err := asegurarCadena(ctx, ej, f, CadenaTrampas, RestoreTrampas()); err != nil {
			if !f.ipv6 {
				return Resultado{ConError, "IPv4: " + err.Error()}
			}
			detalle = append(detalle, "IPv6: "+err.Error())
			continue
		}
		if err := saltoUnicoA(ctx, ej, f, "INPUT", CadenaTrampas, SaltoTrampas()); err != nil {
			if !f.ipv6 {
				return Resultado{ConError, "IPv4: " + err.Error()}
			}
			detalle = append(detalle, "IPv6: "+err.Error())
			continue
		}
		// Lo que sale de las trampas hacia otra interfaz (ZS-8, ZS-9).
		padre := "FORWARD"
		if s, err := ej(ctx, "", f.tabla, "-w", "-t", "filter", "-S", "FORWARD"); err != nil {
			if !f.ipv6 {
				return Resultado{ConError, "IPv4: " + err.Error()}
			}
			detalle = append(detalle, "IPv6: "+err.Error())
			continue
		} else if strings.Contains(s, "-j DOCKER-USER") {
			padre = "DOCKER-USER"
		}
		if err := asegurarCadena(ctx, ej, f, CadenaTrampasSalida, RestoreTrampasSalida(f.ipv6)); err != nil {
			if !f.ipv6 {
				return Resultado{ConError, "IPv4: " + err.Error()}
			}
			detalle = append(detalle, "IPv6: "+err.Error())
			continue
		}
		if err := saltoEnCualquierPuesto(ctx, ej, f, padre, CadenaTrampasSalida, SaltoTrampasSalida()); err != nil {
			if !f.ipv6 {
				return Resultado{ConError, "IPv4: " + err.Error()}
			}
			detalle = append(detalle, "IPv6: "+err.Error())
			continue
		}
		detalle = append(detalle, f.nombre()+" with "+f.tabla+" (outbound in "+padre+")")
	}
	return Resultado{Aplicada, strings.Join(detalle, "; ")}
}

// saltoEnCualquierPuesto es saltoUnicoA sin exigir el primer puesto: en DOCKER-USER
// también va el salto de SD-CONSOLA, que quiere el primero, y los dos cogen paquetes
// distintos (lo que entra por DNAT a la consola; lo que sale de un puente de trampas).
// Así un repaso no los va cambiando de sitio.
func saltoEnCualquierPuesto(ctx context.Context, ej Ejecutor, f familia, padre, cadena string, regla []string) error {
	saltos, err := listarSaltosA(ctx, ej, f, padre, cadena)
	if err != nil {
		return err
	}
	if _, existe := ej(ctx, "", f.tabla, append([]string{"-w", "-t", "filter", "-C", padre}, regla...)...); existe == nil && len(saltos) == 1 {
		return nil
	}
	return saltoUnicoA(ctx, ej, f, padre, cadena, regla)
}

// asegurarCadena rehace una cadena propia solo si no es la que toca: así un repaso no
// deja ni un instante la cadena vacía.
func asegurarCadena(ctx context.Context, ej Ejecutor, f familia, cadena, restore string) error {
	if s, err := ej(ctx, "", f.tabla, "-w", "-t", "filter", "-S", cadena); err == nil {
		var reglas []string
		for _, l := range strings.Split(s, "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "-A ") {
				reglas = append(reglas, l)
			}
		}
		if strings.Join(reglas, "\n") == strings.Join(reglasDe(restore), "\n") {
			return nil
		}
	}
	if _, err := ej(ctx, restore, f.restore, "-w", "--noflush"); err != nil {
		return err
	}
	return nil
}

func reglasDe(restore string) []string {
	var r []string
	for _, l := range strings.Split(restore, "\n") {
		if strings.HasPrefix(l, "-A ") {
			r = append(r, l)
		}
	}
	return r
}

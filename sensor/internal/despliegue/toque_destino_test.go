// SPDX-License-Identifier: AGPL-3.0-only

package despliegue

import (
	"context"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// trampaQuePublica: una trampa con un puerto TCP fijo (2121 → 21), uno por
// parámetro (${puertoWeb} → 80) y otro que solo se enciende con ${conTelnet}.
func trampaQuePublica(id string, parametros map[string]any) plan.TrampaPlan {
	s := plan.TrampaPlan{ID: id, Parametros: parametros, Manifiesto: plan.Manifiesto{Contenedor: &plan.Contenedor{}}}
	type p = struct {
		Interno   int    `json:"interno"`
		Expuesto  any    `json:"expuesto"`
		Protocolo string `json:"protocolo"`
		Si        string `json:"si"`
	}
	s.Manifiesto.Contenedor.Puertos = []p{
		{Interno: 21, Expuesto: float64(2121), Protocolo: "tcp"},
		{Interno: 53, Expuesto: float64(5353), Protocolo: "udp"},
		{Interno: 80, Expuesto: "${puertoWeb}", Protocolo: "tcp"},
		{Interno: 23, Expuesto: float64(2323), Protocolo: "tcp", Si: "conTelnet"},
	}
	return s
}

// C62: la dirección y el puerto de un toque son los de su trampa en el plan.
func TestDestinoDeToque(t *testing.T) {
	ctx := context.Background()
	normal := trampaQuePublica("ftp", map[string]any{"puertoWeb": "8080", "conTelnet": "no"})
	enUna := normal
	enUna.Escucha = "10.0.0.5"
	propia := normal
	propia.Manifiesto.Red = &plan.RedTrampa{Modo: "ip-propia"}
	medidas := Opciones{Escucha: "0.0.0.0", Direcciones: []string{"10.0.0.5", "192.168.1.20"}}
	banco := Opciones{RedPropia: &RedPropia{Puente: "sd-banco", IPFija: "172.31.0.9"}}

	casos := []struct {
		nombre    string
		o         Opciones
		s         plan.TrampaPlan
		direccion string
		puerto    int
		ip        string
		puertoOK  int
	}{
		{"una IP medida de la máquina y su puerto fijo", medidas, normal, "192.168.1.20", 2121, "192.168.1.20", 2121},
		{"la local, con el puerto de su parámetro", medidas, normal, "127.0.0.1", 8080, "127.0.0.1", 8080},
		{"escrita como IPv6 mapeada", medidas, normal, "::ffff:10.0.0.5", 2121, "10.0.0.5", 2121},
		{"un nombre que resuelve a la máquina: se toca la IP", medidas, normal, "localhost", 2121, "127.0.0.1", 2121},
		{"publicada en una sola: esa", medidas, enUna, "10.0.0.5", 2121, "10.0.0.5", 2121},
		{"desplazada en desarrollo", Opciones{Escucha: "127.0.0.1", Desplazar: 10000}, normal, "127.0.0.1", 12121, "127.0.0.1", 12121},
		{"IP propia: la suya y el puerto del contenedor, aunque la orden diga la de la máquina", banco, propia, "10.0.0.5", 2121, "172.31.0.9", 21},
		{"IP propia, pedida por el puerto interno", banco, propia, "172.31.0.9", 80, "172.31.0.9", 80},

		{"otra máquina de la red", medidas, normal, "192.0.2.10", 2121, "", 0},
		{"un nombre que no es de la máquina", medidas, normal, "no-existe.invalid", 2121, "", 0},
		{"un puerto de la máquina que no es de la trampa", medidas, normal, "127.0.0.1", 22, "", 0},
		{"su puerto UDP: el toque es TCP", medidas, normal, "127.0.0.1", 5353, "", 0},
		{"un puerto apagado por su parámetro", medidas, normal, "127.0.0.1", 2323, "", 0},
		{"el expuesto sin desplazar", Opciones{Escucha: "127.0.0.1", Desplazar: 10000}, normal, "127.0.0.1", 2121, "", 0},
		{"publicada en una sola, otra de la máquina", medidas, enUna, "192.168.1.20", 2121, "", 0},
		{"el sensor publica en una sola, otra", Opciones{Escucha: "127.0.0.1"}, normal, "10.0.0.5", 2121, "", 0},
		{"IP propia aún sin elegir", Opciones{RedPropia: &RedPropia{Interfaz: "eth0"}}, propia, "10.0.0.5", 2121, "", 0},
		{"IP propia, un puerto que no es suyo", banco, propia, "172.31.0.9", 22, "", 0},
		{"sin contenedor", medidas, plan.TrampaPlan{ID: "ftp"}, "127.0.0.1", 2121, "", 0},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			ip, puerto, ok := DestinoDeToque(ctx, c.o, c.s, c.direccion, c.puerto)
			if ok != (c.ip != "") || ip != c.ip || puerto != c.puertoOK {
				t.Fatalf("DestinoDeToque = %q, %d, %v; quería %q, %d", ip, puerto, ok, c.ip, c.puertoOK)
			}
		})
	}
}

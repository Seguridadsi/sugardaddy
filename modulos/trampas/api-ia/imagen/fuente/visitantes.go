// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"sync"
	"time"
)

// visitante: lo que la trampa recuerda de cada IP (IPv6: su /64) para las
// ideas 2 («Se acabó el saldo») y 5 (primera instalación abierta). Solo en
// memoria y con tamaño fijo por IP: unos cientos de bytes.
type visitante struct {
	visto time.Time

	// Idea 2: cuántas veces ha usado el modelo (chat o generación) y si ya
	// guardó su propia clave o su propio endpoint en los ajustes de conexión.
	usos      int
	conClave  bool
	baseURL   string // la que guardó (recortada), para enseñarla en los ajustes
	pistaKey  string // los 4 últimos caracteres de la clave que guardó
	modeloAj  string // el modelo que guardó, si lo dijo
	proveedor string

	// Idea 5: la cuenta de administrador que creó en la consola sin reclamar.
	// De la contraseña solo se guarda la huella (para dejarle entrar con ella);
	// la contraseña completa va al registro, no a la memoria.
	reclamada bool
	usuario   string
	nombre    string
	huellaPwd [32]byte
	token     string
	alta      time.Time
}

// maxVisitantes: IP que se recuerdan a la vez. Al llenarse se olvida la que
// lleva más tiempo sin aparecer (recorrer 4096 entradas es barato y solo pasa
// cuando llega una IP nueva con el mapa lleno).
const maxVisitantes = 4096

type visitantes struct {
	mu sync.Mutex
	m  map[string]*visitante
}

// con ejecuta f con el visitante de la IP ip (creado si no existe), bajo el
// candado. Todo acceso pasa por aquí: nadie retiene el puntero fuera.
func (v *visitantes) con(ip string, ahora time.Time, f func(*visitante)) {
	k := claveIP(ip)
	v.mu.Lock()
	defer v.mu.Unlock()
	x, ok := v.m[k]
	if !ok {
		if len(v.m) >= maxVisitantes {
			var viejo string
			var t time.Time
			for kk, vv := range v.m {
				if viejo == "" || vv.visto.Before(t) {
					viejo, t = kk, vv.visto
				}
			}
			delete(v.m, viejo)
		}
		x = &visitante{}
		v.m[k] = x
	}
	x.visto = ahora
	f(x)
}

// huellaClave: sha256 de una contraseña, para compararla sin guardarla.
func huellaClave(p string) [32]byte { return sha256.Sum256([]byte(p)) }

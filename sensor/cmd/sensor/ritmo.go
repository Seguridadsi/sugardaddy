// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/netip"
	"sort"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/adaptador"
	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// Topes de eventos por trampa y minuto (de la hora del propio evento: ponerse
// al día tras estar parado no cuenta). Una trampa atacada sin parar no inunda
// la consola, y el ruido no tapa lo importante:
//   - cada IP de origen tiene su cupo, de leves y de graves, así que un
//     barrido o una sola IP no se comen el de las demás;
//   - lo de severidad alta o crítica tiene un cupo propio que no gasta el ruido;
//   - los dos primeros de cada tipo de evento del honeypot (su valor nativo:
//     cowrie.login.success, cowrie.session.file_download…) de cada IP pasan
//     aunque los cupos estén gastados, de una reserva propia: el acceso, el
//     primer comando o la descarga de un atacante llegan aunque haya ruido;
//   - y nunca se pasa de un techo por trampa.
//
// Lo que llega con conexión de verdad (TCP con su saludo) tiene sus propios
// cupos y su propia reserva, iguales, aparte de lo que no la tiene (UDP, que
// se falsifica): una riada de datagramas con miles de IP inventadas no gasta
// lo que necesita el ataque real para verse con su IP (EVT-6).
//
// Lo que no pasa se resume en un evento «omitidos» con su desglose, y sigue
// en el registro del honeypot.
const (
	porMinuto      = 600  // baja y media, por trampa
	porIPMinuto    = 100  // baja y media, por IP de origen
	gravesMinuto   = 600  // alta y crítica, por trampa
	gravesIPMinuto = 150  // alta y crítica, por IP de origen
	primerosTipo   = 2    // de cada IP y tipo nativo pasan siempre los primeros...
	reservaNuevas  = 400  // ...hasta esta reserva por trampa y minuto
	reservaAgentes = 100  // los dos primeros de cada IP, tipo y User-Agent, de otra reserva
	tiposContados  = 4096 // pares IP y tipo que se cuentan por minuto
	techoMinuto    = 1200 // todo junto, sin contar la reserva, por trampa
	ipsContadas    = 1024 // IP distintas que se cuentan por minuto
	muestraOmitida = 5    // eventos graves omitidos que van de muestra en el resumen
)

var rangoSeveridad = map[string]int{"baja": 0, "media": 1, "alta": 2, "critica": 3}

type ventana struct {
	Trampa string    `json:"trampa"`
	Modulo string    `json:"modulo"`
	Tipo   string    `json:"tipo"`
	Minuto time.Time `json:"minuto"`
	N      int       `json:"n"`
	Leves  int       `json:"leves"`
	Graves int       `json:"graves"`
	Nuevas int       `json:"nuevas"`
	// De la reserva por User-Agent (reservaAgentes), con y sin conexión.
	Agentes  int `json:"agentes,omitempty"`
	AgentesC int `json:"agentesC,omitempty"`
	// Los mismos contadores para lo que llega con conexión establecida.
	NC       int               `json:"nc,omitempty"`
	LevesC   int               `json:"levesC,omitempty"`
	GravesC  int               `json:"gravesC,omitempty"`
	NuevasC  int               `json:"nuevasC,omitempty"`
	Omitidos adaptador.Resumen `json:"omitidos"`
	// Por IP y por IP y tipo, aparte para lo que llega sin conexión (sin) y con ella
	// (con): una riada UDP con miles de IP inventadas llena las suyas, no las de las
	// IP de verdad (F8; antes era un mapa común y las TCP nuevas se quedaban sin cupo).
	sin, con cuentas
	trampa   plan.TrampaPlan
}

type cuentas struct {
	porIP   map[string]*porOrigen
	porTipo map[string]int
}

func (c cuentas) copia() cuentas {
	x := cuentas{porIP: make(map[string]*porOrigen, len(c.porIP)), porTipo: make(map[string]int, len(c.porTipo))}
	for k, n := range c.porTipo {
		x.porTipo[k] = n
	}
	for ip, n := range c.porIP {
		o := *n
		x.porIP[ip] = &o
	}
	return x
}

type porOrigen struct{ leves, graves int }

type ritmo map[string]*ventana

// copia para trabajar sobre ella: solo se queda si la cola de salida se
// escribe (si no, esas líneas se vuelven a leer y no hay que contarlas dos veces).
func (r ritmo) copia() ritmo {
	c := ritmo{}
	for k, v := range r {
		x := *v
		x.sin, x.con = v.sin.copia(), v.con.copia()
		x.Omitidos = v.Omitidos.Copia()
		c[k] = &x
	}
	return c
}

// pasa dice si el evento se manda. Si cambia de minuto y en el anterior se
// omitió algo, devuelve también su resumen, que va antes.
func (r ritmo) pasa(sensor string, t plan.TrampaPlan, e evento.Evento) (bool, *evento.Evento) {
	cuando, err := time.Parse(time.RFC3339Nano, e.Cuando)
	if err != nil {
		return true, nil
	}
	m := cuando.UTC().Truncate(time.Minute)
	v := r[t.ID]
	// Un evento de un minuto anterior al de la ventana (dos escritores intercalados,
	// o retenido en su máquina) cuenta en el minuto en curso: volver atrás pondría los
	// cupos a cero cada vez (F8).
	if v != nil && m.Before(v.Minuto) {
		m = v.Minuto
	}
	var resumen *evento.Evento
	if v == nil || !v.Minuto.Equal(m) {
		if v != nil && v.Omitidos.N > 0 {
			o := adaptador.Omitidos(sensor, t, v.Minuto, v.Omitidos)
			resumen = &o
		}
		v = &ventana{Trampa: t.ID, Minuto: m}
		r[t.ID] = v
	}
	v.trampa, v.Modulo, v.Tipo = t, t.Manifiesto.ID, t.Manifiesto.Tipo
	grave := rangoSeveridad[e.Severidad] >= 2
	ip := origenDeCupo(e.Origen.IP)
	// Con conexión o sin ella, cada uno gasta sus contadores.
	total, leves, graves, nuevas, agentes, c := &v.N, &v.Leves, &v.Graves, &v.Nuevas, &v.Agentes, &v.sin
	if e.ConexionEstablecida {
		total, leves, graves, nuevas, agentes, c = &v.NC, &v.LevesC, &v.GravesC, &v.NuevasC, &v.AgentesC, &v.con
	}
	if c.porIP == nil {
		c.porIP, c.porTipo = map[string]*porOrigen{}, map[string]int{}
	}
	o := c.porIP[ip]
	if o == nil {
		o = &porOrigen{}
		if len(c.porIP) < ipsContadas {
			c.porIP[ip] = o
		}
	}
	// Los primeros de cada IP y tipo salen de su propia reserva y no gastan
	// los cupos de la trampa; el resto, de los cupos.
	clave := ip + "|" + e.Nativa
	n, contado := c.porTipo[clave]
	deReserva := n < primerosTipo && *nuevas < reservaNuevas && (contado || len(c.porTipo) < tiposContados)
	ok := deReserva
	if !deReserva && *total < techoMinuto {
		if grave {
			ok = *graves < gravesMinuto && o.graves < gravesIPMinuto
		} else {
			ok = *leves < porMinuto && o.leves < porIPMinuto
		}
	}
	// Un agente que no se había visto en esta IP y tipo: la sonda de un agente de IA con su
	// propio User-Agent pasa aunque la IP ya haya gastado sus dos primeros del tipo y sus
	// cupos con ruido. Reserva aparte y acotada: un User-Agent distinto por petición no
	// gasta la de los tipos nuevos.
	ka, deAgente := "", false
	if !ok {
		if ag := agenteDe(e); ag != "" {
			ka = clave + "|" + ag
			na, vista := c.porTipo[ka]
			if na < primerosTipo && *agentes < reservaAgentes && (vista || len(c.porTipo) < tiposContados) {
				ok, deAgente = true, true
			}
		}
	}
	if !ok {
		v.Omitidos.Apuntar(e, muestraOmitida)
		return false, resumen
	}
	if grave {
		o.graves++
	} else {
		o.leves++
	}
	if deAgente {
		c.porTipo[ka]++
		*agentes++
		return true, resumen
	}
	if deReserva {
		c.porTipo[clave]++
		*nuevas++
		return true, resumen
	}
	*total++
	if grave {
		*graves++
	} else {
		*leves++
	}
	return true, resumen
}

// agenteDe es el User-Agent que declara el evento, recortado, o "" si no trae. Una IP
// que ya había gastado sus dos primeros «git.http.get» (o «wsus.sondeo», «s3.sonda»)
// con ruido y su cupo de leves perdía la sonda de un agente de IA con su propio
// User-Agent, que es justo lo que quien mira quiere ver: de ahí la reserva por agente.
func agenteDe(e evento.Evento) string {
	for _, k := range []string{"agente", "user_agent", "ua"} {
		if s, ok := e.Detalle[k].(string); ok && s != "" {
			if len(s) > 80 {
				s = s[:80]
			}
			return s
		}
	}
	return ""
}

// vencidos devuelve los resúmenes de los minutos ya cerrados. Un minuto se
// cierra cuando su trampa ya no está leyendo (en esta vuelta no ha dado
// líneas: si se está poniendo al día, lo cerrará su siguiente evento) y han
// pasado dos minutos desde él.
func (r ritmo) vencidos(sensor string, ahora time.Time, leyendo map[string]bool) []evento.Evento {
	ids := make([]string, 0, len(r))
	for id := range r {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var res []evento.Evento
	for _, id := range ids {
		v := r[id]
		if v.Omitidos.N > 0 && !leyendo[id] && ahora.Sub(v.Minuto) > 2*time.Minute {
			t := v.trampa
			if t.ID == "" {
				// Recuperada del estado: la trampa puede no estar ya en el plan.
				t.ID, t.Manifiesto.ID, t.Manifiesto.Tipo = v.Trampa, v.Modulo, v.Tipo
			}
			res = append(res, adaptador.Omitidos(sensor, t, v.Minuto, v.Omitidos))
			delete(r, id)
		}
	}
	return res
}

// pendientes son las ventanas con omitidos aún sin resumir: se guardan en el
// estado para que un reinicio no las pierda.
func (r ritmo) pendientes() []ventana {
	var p []ventana
	for _, v := range r {
		if v.Omitidos.N > 0 {
			p = append(p, *v)
		}
	}
	sort.Slice(p, func(i, j int) bool { return p[i].Trampa < p[j].Trampa })
	return p
}

// ritmoDe recupera las ventanas guardadas en el estado.
func ritmoDe(guardadas []ventana) ritmo {
	r := ritmo{}
	for _, v := range guardadas {
		x := v
		r[v.Trampa] = &x
	}
	return r
}

// origenDeCupo es con lo que se cuenta el cupo de un origen: su dirección en forma
// normal y, de una IPv6, su /64 (lo que tiene un solo cliente). Con la dirección
// completa, quien tuviera un /64 estrenaba cupo, y reserva de primeros, por cada una
// de sus 18 trillones de direcciones, y el tope por IP no frenaba nada. Lo que no
// sea una IP se cuenta tal cual.
func origenDeCupo(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.WithZone("").Unmap()
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/evento"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

var minutoPrueba = time.Date(2026, 10, 17, 10, 0, 0, 0, time.UTC)

func trampaPrueba() plan.TrampaPlan {
	var tp plan.TrampaPlan
	tp.ID, tp.Manifiesto.ID, tp.Manifiesto.Tipo = "web", "retencion-web", "contenedor"
	return tp
}

func ev(ms int, ip, severidad string) evento.Evento {
	e := evento.Evento{Cuando: minutoPrueba.Add(time.Duration(ms) * time.Millisecond).Format(time.RFC3339Nano), Severidad: severidad, Accion: "otra"}
	e.Origen.IP = ip
	return e
}

func TestElRuidoNoTapaLoGrave(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	// 1000 eventos leves de muchas IP (un barrido con orígenes falsos): pasan
	// los de la reserva de IP nuevas y el cupo de leves, y nada más.
	pasan := 0
	for i := 0; i < 1000; i++ {
		if ok, _ := r.pasa("s", tp, ev(i, fmt.Sprintf("10.0.%d.%d", i/250, i%250), "baja")); ok {
			pasan++
		}
	}
	if pasan != reservaNuevas+porMinuto {
		t.Fatalf("leves que pasan: %d, el tope es %d", pasan, reservaNuevas+porMinuto)
	}
	// Un evento crítico de otra IP en el mismo minuto pasa igual.
	if ok, _ := r.pasa("s", tp, ev(800, "198.51.100.7", "critica")); !ok {
		t.Fatal("lo crítico tiene su propio cupo")
	}
}

func TestUnaIPNoSeComeElCupoDeLasDemas(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	for i := 0; i < 300; i++ {
		r.pasa("s", tp, ev(i, "203.0.113.9", "media"))
	}
	if ok, _ := r.pasa("s", tp, ev(400, "203.0.113.9", "media")); ok {
		t.Fatal("una sola IP tiene su cupo por minuto")
	}
	if ok, _ := r.pasa("s", tp, ev(401, "192.0.2.1", "media")); !ok {
		t.Fatal("otra IP sigue pasando")
	}
}

func TestElResumenDiceQueSeHaOmitido(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	for i := 0; i < 150; i++ {
		r.pasa("s", tp, ev(i, "203.0.113.9", "media"))
	}
	for i := 0; i < 700; i++ {
		r.pasa("s", tp, ev(200+i, "203.0.113.10", "alta"))
	}
	ok, resumen := r.pasa("s", tp, evento.Evento{Cuando: minutoPrueba.Add(time.Minute).Format(time.RFC3339Nano), Severidad: "baja"})
	if !ok || resumen == nil {
		t.Fatal("el primer evento del minuto siguiente trae el resumen")
	}
	d := resumen.Detalle
	// Cada IP: sus 100 leves o sus 150 graves (contando sus primeros).
	if d["omitidos"] != 600 || resumen.Severidad != "alta" || resumen.Trampa.Modulo != "retencion-web" {
		t.Fatalf("resumen: %+v", resumen)
	}
	if ps := d["porSeveridad"].(map[string]int); ps["media"] != 50 || ps["alta"] != 550 {
		t.Fatalf("desglose por severidad: %v", ps)
	}
	if d["muestra"] == nil {
		t.Fatal("lleva una muestra de lo grave omitido")
	}
}

func TestPonerseAlDiaNoCuentaYLosResumenesSobrevivenAlReinicio(t *testing.T) {
	tp := trampaPrueba()
	r := ritmo{}
	for i := 0; i < 2000; i++ {
		if ok, _ := r.pasa("s", tp, evento.Evento{Cuando: minutoPrueba.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano), Severidad: "baja"}); !ok {
			t.Fatal("eventos repartidos en el tiempo no se omiten")
		}
	}
	r = ritmo{}
	for i := 0; i < reservaNuevas+porMinuto+50; i++ {
		r.pasa("s", tp, ev(i, fmt.Sprintf("10.1.%d.%d", i/250, i%250), "baja"))
	}
	if v := r.vencidos("s", minutoPrueba.Add(3*time.Minute), map[string]bool{"web": true}); len(v) != 0 {
		t.Fatal("mientras la trampa sigue leyendo, su minuto no se cierra")
	}
	// Se guarda en el estado y se recupera tras un reinicio, aunque la trampa ya no esté en el plan.
	b, _ := json.Marshal(r.pendientes())
	var guardadas []ventana
	if err := json.Unmarshal(b, &guardadas); err != nil {
		t.Fatal(err)
	}
	r2 := ritmoDe(guardadas)
	v := r2.vencidos("s", minutoPrueba.Add(3*time.Minute), nil)
	if len(v) != 1 || v[0].Detalle["omitidos"] != 50 || v[0].Trampa.Modulo != "retencion-web" || v[0].Trampa.Tipo != "contenedor" {
		t.Fatalf("vencidos tras reiniciar: %+v", v)
	}
}

func TestUnaIPConEventosGravesNoTapaLosDeOtra(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	// hydra: cientos de logins fallidos (alta) desde una sola IP.
	for i := 0; i < 700; i++ {
		r.pasa("s", tp, ev(i, "203.0.113.9", "alta"))
	}
	if ok, _ := r.pasa("s", tp, ev(800, "203.0.113.9", "alta")); ok {
		t.Fatal("una IP tiene su cupo de graves")
	}
	// El login correcto y el comando de otro atacante pasan.
	for i, sev := range []string{"critica", "critica", "alta", "critica"} {
		if ok, _ := r.pasa("s", tp, ev(900+i, "198.51.100.7", sev)); !ok {
			t.Fatalf("el evento %d de otra IP tiene que pasar", i)
		}
	}
}

func TestLosPrimerosDeCadaIPNuevaPasanAunqueTodoEsteLleno(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	for i := 0; i < 1500; i++ {
		r.pasa("s", tp, ev(i, fmt.Sprintf("10.2.%d.%d", i/250, i%250), "critica"))
	}
	// Gastado todo, una IP más se ve igual (su primer evento).
	if ok, _ := r.pasa("s", tp, ev(1600, "192.0.2.77", "baja")); !ok {
		t.Fatal("el primer evento de una IP nueva sale de la reserva")
	}
}

func evc(ms int, ip, nativa, accion, severidad string) evento.Evento {
	e := ev(ms, ip, severidad)
	e.Nativa, e.Accion = nativa, accion
	return e
}

// La revisión: una sesión que mete basura antes de descargar no se tapa su descarga.
func TestUnaSesionNoTapaSuPropiaDescarga(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	ip := "203.0.113.9"
	for i, n := range []string{"cowrie.session.connect", "cowrie.client.version", "cowrie.client.kex"} {
		r.pasa("s", tp, evc(i, ip, n, "conexion", "baja"))
	}
	r.pasa("s", tp, evc(3, ip, "cowrie.login.success", "autenticacion", "alta"))
	for i := 0; i < 200; i++ {
		r.pasa("s", tp, evc(10+2*i, ip, "cowrie.command.input", "comando", "critica"))
		r.pasa("s", tp, evc(11+2*i, ip, "cowrie.command.failed", "comando", "critica"))
	}
	if ok, _ := r.pasa("s", tp, evc(900, ip, "cowrie.session.file_download", "descarga", "critica")); !ok {
		t.Fatal("la descarga de la sesión tiene que llegar")
	}
}

// La revisión: con el cupo de graves lleno por varios hydra, otro atacante se ve entero.
func TestConHydraLlenandoElCupoOtroAtacanteSeVe(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	for k := 0; k < 5; k++ {
		ip := fmt.Sprintf("198.51.100.%d", k+1)
		for i := 0; i < 200; i++ {
			r.pasa("s", tp, evc(k*1000+i, ip, "cowrie.login.failed", "autenticacion", "alta"))
		}
	}
	nuevo := "192.0.2.50"
	for i, n := range []string{"cowrie.session.connect", "cowrie.client.version", "cowrie.client.kex"} {
		r.pasa("s", tp, evc(6000+i, nuevo, n, "conexion", "baja"))
	}
	for i, x := range [][3]string{{"cowrie.login.success", "autenticacion", "alta"}, {"cowrie.command.input", "comando", "critica"}, {"cowrie.session.file_download", "descarga", "critica"}} {
		if ok, _ := r.pasa("s", tp, evc(6100+i, nuevo, x[0], x[1], x[2])); !ok {
			t.Fatalf("%s del atacante nuevo tiene que llegar", x[0])
		}
	}
}

// EVT-6: una riada de datagramas falsificados (sin conexión) desde miles de IP
// gasta sus cupos, no los del ataque real por TCP en la misma trampa, que se
// sigue viendo entero y con su IP.
func TestLaRiadaSinConexionNoTapaElAtaqueConConexion(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	for i := 0; i < 5000; i++ {
		e := evc(i%50000, fmt.Sprintf("10.%d.%d.%d", i/62500, (i/250)%250, i%250), "kerberos.as_req", "autenticacion", "alta")
		r.pasa("s", tp, e)
	}
	real := "203.0.113.66"
	for i := 0; i < 300; i++ {
		e := evc(50000+i, real, fmt.Sprintf("ldap.search.%d", i%3), "consulta", "alta")
		e.ConexionEstablecida = true
		if ok, _ := r.pasa("s", tp, e); !ok && i < gravesIPMinuto {
			t.Fatalf("el evento %d del ataque con conexión se omitió tras la riada sin conexión", i)
		}
	}
	// Y la riada sin conexión sigue acotada como siempre.
	if ok, _ := r.pasa("s", tp, evc(59000, "10.250.0.1", "kerberos.as_req", "autenticacion", "alta")); ok {
		t.Fatal("sin conexión, los cupos gastados siguen gastados")
	}
}

// F8 (revisión del 2026-11-14): una riada UDP con más IP inventadas de las que se
// cuentan llenaba la cuenta común de IP, y desde ahí cada IP TCP nueva iba sin cupo
// propio: una sola gastaba el de la trampa. Ahora cada clase tiene su cuenta.
func TestLaRiadaSinConexionNoDejaSinCupoAUnaIPConConexion(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	for i := 0; i < 2*ipsContadas; i++ {
		r.pasa("s", tp, evc(i, fmt.Sprintf("10.%d.%d.1", i/250, i%250), "udp.x", "consulta", "baja"))
	}
	pasan := 0
	for i := 0; i < porMinuto; i++ {
		e := evc(10000+i, "203.0.113.7", "tcp.x", "consulta", "baja")
		e.ConexionEstablecida = true
		if ok, _ := r.pasa("s", tp, e); ok {
			pasan++
		}
	}
	if pasan > porIPMinuto+primerosTipo {
		t.Fatalf("una sola IP con conexión pasó %d eventos leves (su cupo es %d)", pasan, porIPMinuto)
	}
}

// F8: eventos de un minuto anterior intercalados (dos escritores, o retenidos) no
// ponen los cupos a cero: cuentan en el minuto en curso.
func TestUnMinutoAnteriorNoReiniciaLosCupos(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	pasan := 0
	for i := 0; i < 4*porIPMinuto; i++ {
		e := ev(60000+i, "203.0.113.8", "baja") // 10:01
		if i%2 == 1 {
			e = ev(59000-i, "203.0.113.8", "baja") // 10:00, ya pasado
		}
		if ok, resumen := r.pasa("s", tp, e); ok {
			pasan++
		} else if resumen != nil {
			t.Fatal("volver a un minuto anterior no cierra la ventana")
		}
	}
	if pasan > porIPMinuto+primerosTipo {
		t.Fatalf("pasaron %d (el cupo de la IP es %d)", pasan, porIPMinuto)
	}
}

func TestUnaIPv6SeCuentaPorSuSesentaYCuatro(t *testing.T) {
	r, tp := ritmo{}, trampaPrueba()
	// Un /64 entero gira por 300 direcciones distintas: cuenta como un solo origen.
	for i := 0; i < 300; i++ {
		r.pasa("s", tp, ev(i, fmt.Sprintf("2001:db8:aa:bb::%x", i+1), "media"))
	}
	if ok, _ := r.pasa("s", tp, ev(400, "2001:db8:aa:bb:ffff::1", "media")); ok {
		t.Fatal("otra dirección del mismo /64 no estrena cupo")
	}
	if ok, _ := r.pasa("s", tp, ev(401, "2001:db8:aa:cc::1", "media")); !ok {
		t.Fatal("otro /64 sigue pasando")
	}
	// La IPv4 y su forma mapeada son el mismo origen.
	if origenDeCupo("::ffff:203.0.113.9") != origenDeCupo("203.0.113.9") || origenDeCupo("fe80::1%eth0") != origenDeCupo("fe80::2") {
		t.Fatal("forma mapeada y zona se normalizan")
	}
	if origenDeCupo("no-es-ip") != "no-es-ip" {
		t.Fatal("lo que no es IP se cuenta tal cual")
	}
}

// Una IP que ya gastó su cupo de leves y sus dos primeros de un tipo no pierde la
// sonda de un agente con su propio User-Agent (fallo 29 de la prueba global).
func TestRitmoReservaPorAgente(t *testing.T) {
	r := ritmo{}
	tp := plan.TrampaPlan{ID: "g", Manifiesto: plan.Manifiesto{ID: "git", Tipo: "git"}}
	mk := func(ua string) evento.Evento {
		return evento.Evento{
			Cuando: "2026-12-14T10:00:05Z", Severidad: "baja", Nativa: "git.http.get",
			Origen:  evento.Origen{IP: "10.0.0.10"},
			Detalle: map[string]any{"agente": ua},
		}
	}
	for i := 0; i < 200; i++ {
		r.pasa("s", tp, mk("curl/8"))
	}
	if ok, _ := r.pasa("s", tp, mk("curl/8")); ok {
		t.Fatal("el ruido del mismo agente tendría que estar omitido")
	}
	if ok, _ := r.pasa("s", tp, mk("ARTEX-worker/1.0")); !ok {
		t.Fatal("la sonda de un agente nuevo tiene que pasar de la reserva")
	}
}

// Un User-Agent distinto por petición gasta solo su reserva (reservaAgentes): los tipos
// nuevos de otra IP siguen pasando de la reserva de siempre.
func TestRitmoReservaPorAgenteAcotada(t *testing.T) {
	r := ritmo{}
	tp := plan.TrampaPlan{ID: "g", Manifiesto: plan.Manifiesto{ID: "git", Tipo: "git"}}
	pasan := 0
	for i := 0; i < 1000; i++ {
		e := evento.Evento{
			Cuando: "2026-12-14T10:00:05Z", Severidad: "baja", Nativa: "git.http.get",
			Origen:  evento.Origen{IP: "10.0.0.10"},
			Detalle: map[string]any{"agente": fmt.Sprintf("ua-%d", i)},
		}
		if ok, _ := r.pasa("s", tp, e); ok {
			pasan++
		}
	}
	// 2 de la reserva de tipo, 100 de leves de la IP y, como mucho, reservaAgentes más.
	if pasan > 2+porIPMinuto+reservaAgentes {
		t.Fatalf("pasan %d: la reserva por agente no está acotada", pasan)
	}
	ok, _ := r.pasa("s", tp, evento.Evento{
		Cuando: "2026-12-14T10:00:06Z", Severidad: "alta", Nativa: "git.login.success",
		Origen: evento.Origen{IP: "10.0.0.11"},
	})
	if !ok {
		t.Fatal("un tipo nuevo de otra IP tiene que seguir pasando")
	}
}

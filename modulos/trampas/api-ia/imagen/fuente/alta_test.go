// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func conAlta(c *conf) { c.primeraInstalacion = true }

func TestAltaApagadaComoHoy(t *testing.T) {
	_, ts, ruta := servidorIPs(t, "")
	for _, r := range []struct{ metodo, ruta, cuerpo string }{
		{http.MethodGet, "/api/config", ""},
		{http.MethodPost, "/api/v1/auths/signup", `{"email":"a@b.example","password":"larga-larga"}`},
		{http.MethodPost, "/api/v1/auths/signin", `{"email":"a@b.example","password":"larga-larga"}`},
	} {
		c, b, _ := pedir(t, r.metodo, ts.URL+r.ruta, r.cuerpo, nil)
		if c != 404 || b != "404 page not found" {
			t.Fatalf("%s apagado: %d %s", r.ruta, c, b)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if cuantos(t, ruta, evTakeover)+cuantos(t, ruta, evSetupDenied) != 0 {
		t.Fatal("apagado no hay alta")
	}
	// Los ajustes de conexión (idea 2) se ven siempre.
	if c, _, _ := pedir(t, http.MethodGet, ts.URL+"/openai/config", "", nil); c != 200 {
		t.Fatalf("ajustes apagado: %d", c)
	}
}

func TestPrimeraInstalacionPorIP(t *testing.T) {
	s, ts, ruta := servidorIPs(t, "lab-clave", conAlta)
	a, b := desdeIP("203.0.113.30"), desdeIP("203.0.113.31")

	_, cfg, _ := pedir(t, http.MethodGet, ts.URL+"/api/config", "", a)
	if !strings.Contains(cfg, `"name":"Open WebUI"`) || !strings.Contains(cfg, `"onboarding":true`) {
		t.Fatalf("sin reclamar: %s", cfg)
	}

	// Contraseña corta: error de validación y alta denegada.
	c, r := post(t, ts.URL+"/api/v1/auths/signup", `{"name":"Admin","email":"op@x.example","password":"corta"}`, a)
	if c != 400 || !strings.Contains(r, "at least 8 characters") {
		t.Fatalf("contraseña corta: %d %s", c, r)
	}
	d := conEvento(t, ruta, evSetupDenied, nil)
	if d["password"] != "corta" || d["aviso"] != avisoCorta {
		t.Fatalf("denegada: %v", d)
	}

	// Alta buena: toma la consola, con la contraseña completa en el registro.
	pwd := "Operador-Elegida-2026!"
	c, r = post(t, ts.URL+"/api/v1/auths/signup", `{"name":"Admin","email":"Op@X.example","password":"`+pwd+`"}`, a)
	if c != 200 || !strings.Contains(r, `"role":"admin"`) || !strings.Contains(r, `"token":"eyJ`) {
		t.Fatalf("alta: %d %s", c, r)
	}
	e := conEvento(t, ruta, evTakeover, nil)
	if e["usuario"] != "Op@X.example" || e["password"] != pwd || e["grave"] != graveToma || e["src_ip"] != "203.0.113.30" {
		t.Fatalf("toma: %v", e)
	}
	if _, cfg, _ = pedir(t, http.MethodGet, ts.URL+"/api/config", "", a); strings.Contains(cfg, "onboarding") {
		t.Fatalf("ya reclamada sigue en onboarding: %s", cfg)
	}

	// Repetir desde la misma IP: ya inicializada.
	c, r = post(t, ts.URL+"/api/v1/auths/signup", `{"name":"Otro","email":"otro@x.example","password":"otra-larga-123"}`, a)
	if c != 403 || !strings.Contains(r, "already initialized") {
		t.Fatalf("repetición: %d %s", c, r)
	}
	if conEvento(t, ruta, evSetupDenied, func(e map[string]any) bool { return e["aviso"] == avisoYaReclamada }) == nil {
		t.Fatal("falta la repetición denegada")
	}
	if cuantos(t, ruta, evTakeover) != 1 {
		t.Fatal("solo una toma por IP")
	}

	// La otra IP sigue viéndola sin reclamar y la reclama por su cuenta.
	if _, cfg, _ = pedir(t, http.MethodGet, ts.URL+"/api/config", "", b); !strings.Contains(cfg, `"onboarding":true`) {
		t.Fatalf("otra IP: %s", cfg)
	}
	if c, r = post(t, ts.URL+"/api/v1/auths/signin", `{"email":"op@x.example","password":"`+pwd+`"}`, b); c != 400 {
		t.Fatalf("la otra IP no entra con la cuenta de la primera: %d %s", c, r)
	}
	if c, _ = post(t, ts.URL+"/api/v1/auths/signup", `{"name":"B","email":"b@x.example","password":"la-de-b-123"}`, b); c != 200 {
		t.Fatalf("alta de la otra IP: %d", c)
	}

	// Entrar con lo elegido (el correo sin distinguir mayúsculas).
	c, r, h := pedir(t, http.MethodPost, ts.URL+"/api/v1/auths/signin", `{"email":"op@x.example","password":"`+pwd+`"}`, a)
	if c != 200 || !strings.Contains(r, `"email":"op@x.example"`) || !strings.Contains(h.Get("Set-Cookie"), "token=") {
		t.Fatalf("entrada: %d %s", c, r)
	}
	if c, _ = post(t, ts.URL+"/api/v1/auths/signin", `{"email":"op@x.example","password":"mala-mala-mala"}`, a); c != 400 {
		t.Fatalf("entrada mala: %d", c)
	}
	l := conEvento(t, ruta, evConsoleLogin, func(e map[string]any) bool { return e["aceptada"] == "yes" })
	if l["password"] != pwd {
		t.Fatalf("entrada apuntada: %v", l)
	}

	// Con su token pasa a los ajustes aunque la API tenga clave.
	var token string
	s.vis.con("203.0.113.30", time.Now(), func(v *visitante) { token = v.token })
	cab := desdeIP("203.0.113.30")
	cab["Authorization"] = "Bearer " + token
	if c, _, _ := pedir(t, http.MethodGet, ts.URL+"/openai/config", "", cab); c != 200 {
		t.Fatalf("ajustes con la sesión: %d", c)
	}
	if c, _, _ := pedir(t, http.MethodGet, ts.URL+"/openai/config", "", b); c != 401 {
		t.Fatalf("ajustes sin sesión ni clave: %d", c)
	}
}

func TestVisitantesAcotados(t *testing.T) {
	v := &visitantes{m: map[string]*visitante{}}
	ahora := time.Now()
	for i := 0; i < maxVisitantes+100; i++ {
		v.con(aleatorioHex(4), ahora.Add(time.Duration(i)*time.Millisecond), func(*visitante) {})
	}
	if len(v.m) != maxVisitantes {
		t.Fatalf("el mapa de visitantes no tiene tope: %d", len(v.m))
	}
}

// SPDX-License-Identifier: AGPL-3.0-only

package main

// Idea 5 de honey-artex: primera instalación abierta.
//
// Con el parámetro primeraInstalacion encendido (SD_IA_PRIMERA_INSTALACION=si),
// delante del Ollama aparece la API de un Open WebUI recién instalado: cada IP
// lo ve sin reclamar (GET /api/config dice "onboarding": true) hasta que ella
// misma crea la cuenta de administrador con POST /api/v1/auths/signup. Desde
// ahí esa IP entra con POST /api/v1/auths/signin con lo que eligió, y las
// demás siguen viéndolo sin reclamar. La contraseña elegida va completa al
// registro (ia.console.takeover): sirve para reconocer al mismo operador en
// varias IP. En memoria solo queda su huella, para dejarle entrar.
//
// Apagado (lo normal), estas rutas no se montan: caen en la raíz y dan el 404
// de Ollama, como cualquier ruta desconocida. Los ajustes de conexión de la
// idea 2 (/openai/config, /openai/verify, en saldo.go) no dependen de esto.

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"unicode/utf8"
)

// versionWebUI: la versión de Open WebUI que anuncia la fachada.
const versionWebUI = "0.6.18"

// Qué se apunta.
const (
	graveToma        = "Created the first admin account on an unclaimed console"
	avisoYaReclamada = "already initialized: this IP already created the admin account"
	avisoCorta       = "password shorter than 8 characters"
	avisoCorreo      = "invalid email"
)

// montarAlta añade las rutas de la fachada si el parámetro está encendido.
func (s *servidor) montarAlta(mux *http.ServeMux) {
	if !s.cfg.primeraInstalacion {
		return
	}
	mux.HandleFunc("/api/config", s.webuiConfig)
	mux.HandleFunc("/api/v1/auths/signup", s.webuiSignup)
	mux.HandleFunc("/api/v1/auths/signin", s.webuiSignin)
}

// reclamada dice si la IP ya creó su cuenta.
func (s *servidor) reclamada(ip string) bool {
	ok := false
	s.vis.con(ip, s.reloj(), func(v *visitante) { ok = v.reclamada })
	return ok
}

// webuiConfig: GET /api/config, lo primero que pide el navegador de Open WebUI.
// Sin reclamar, "onboarding": true lleva al asistente «Create Admin Account».
func (s *servidor) webuiConfig(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.metodoAPI(w, d, r, http.MethodGet) {
		return
	}
	s.descubre(d, r, http.StatusOK, "")
	libre := !s.reclamada(d.ip)
	c := obj{
		{"status", true}, {"name", "Open WebUI"}, {"version", versionWebUI}, {"default_locale", ""},
		{"oauth", obj{{"providers", obj{}}}},
		{"features", obj{
			{"auth", true}, {"auth_trusted_header", false}, {"enable_ldap", false}, {"enable_api_key", true},
			{"enable_signup", libre}, {"enable_login_form", true}, {"enable_websocket", true},
		}},
	}
	if libre {
		c = append(c, kv{"onboarding", true})
	}
	escribirJSON(w, http.StatusOK, c)
}

// pideCuenta: el cuerpo de signup y signin de Open WebUI.
type pideCuenta struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// correoValido: lo mínimo que exige Open WebUI (algo@algo.algo).
func correoValido(c string) bool {
	u, dom, ok := strings.Cut(c, "@")
	return ok && u != "" && strings.Contains(dom, ".") && !strings.ContainsAny(c, " \t\r\n")
}

// sesionWebUI: la respuesta de un alta o una entrada buenas, con su token
// (con la forma de un JWT de Open WebUI) y la cookie que pone el servidor.
func (s *servidor) sesionWebUI(w http.ResponseWriter, v visitante) {
	http.SetCookie(w, &http.Cookie{Name: "token", Value: v.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	escribirJSON(w, http.StatusOK, obj{
		{"token", v.token}, {"token_type", "Bearer"}, {"expires_at", nil},
		{"permissions", obj{
			{"workspace", obj{{"models", true}, {"knowledge", true}, {"prompts", true}, {"tools", true}}},
			{"chat", obj{{"controls", true}, {"file_upload", true}, {"delete", true}, {"edit", true}, {"temporary", true}}},
		}},
		{"id", idDeToken(v.token)}, {"email", v.usuario}, {"name", v.nombre}, {"role", "admin"},
		{"profile_image_url", "/user.png"},
	})
}

// nuevoToken: un token con la forma de los de Open WebUI (HS256 con el id del
// usuario); no firma nada: solo se compara con el guardado para esa IP.
func nuevoToken() string {
	h := aleatorioHex(16)
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	cuerpo := base64.RawURLEncoding.EncodeToString([]byte(`{"id":"` + id + `"}`))
	firma := base64.RawURLEncoding.EncodeToString([]byte(aleatorioHex(16)))
	return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + cuerpo + "." + firma
}

// idDeToken saca el id de usuario del token que se dio.
func idDeToken(t string) string {
	partes := strings.Split(t, ".")
	if len(partes) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(partes[1])
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(string(b), `{"id":"`), `"}`)
}

// webuiSignup: POST /api/v1/auths/signup. La primera cuenta de cada IP es la
// de administrador y reclama la consola para esa IP.
func (s *servidor) webuiSignup(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.metodoAPI(w, d, r, http.MethodPost) {
		return
	}
	var p pideCuenta
	pet, ok := s.leer(w, r, d, evSetupDenied, &p, true)
	if !ok {
		return
	}
	defer pet.soltar()
	usuario := recortar(strings.TrimSpace(primero(p.Email, p.Name)), maxCodUsuario)
	ev := s.base(evSetupDenied, d, r)
	ev.API = "openwebui"
	ev.Usuario = usuario
	ev.Password = recortar(p.Password, maxCodClave)

	negar := func(estado int, aviso string, detalle string) {
		ev.Estado, ev.Aviso = estado, aviso
		s.reg.escribir(ev)
		pet.soltar()
		errorDetalle(w, estado, detalle)
	}
	switch {
	case pet.err != nil:
		pet.soltar()
		s.descubre(d, r, http.StatusBadRequest, "")
		errorDetalle(w, http.StatusBadRequest, "There was an error parsing the body")
		return
	case s.reclamada(d.ip):
		negar(http.StatusForbidden, avisoYaReclamada,
			"This instance is already initialized: the admin account has already been created. Please sign in.")
		return
	case !correoValido(strings.TrimSpace(p.Email)):
		negar(http.StatusBadRequest, avisoCorreo, "Invalid email format")
		return
	case utf8.RuneCountInString(p.Password) < 8:
		negar(http.StatusBadRequest, avisoCorta, "Password must be at least 8 characters long.")
		return
	}

	// Se reclama bajo el candado: dos altas a la vez de la misma IP no pueden
	// ganar las dos.
	var hecha visitante
	gana := false
	s.vis.con(d.ip, s.reloj(), func(v *visitante) {
		if v.reclamada {
			return
		}
		gana = true
		v.reclamada = true
		v.usuario = recortar(strings.ToLower(strings.TrimSpace(p.Email)), maxCodUsuario)
		v.nombre = recortar(strings.TrimSpace(p.Name), maxCodUsuario)
		v.huellaPwd = huellaClave(p.Password)
		v.token = nuevoToken()
		v.alta = s.reloj()
		hecha = *v
	})
	if !gana {
		negar(http.StatusForbidden, avisoYaReclamada,
			"This instance is already initialized: the admin account has already been created. Please sign in.")
		return
	}
	ev.EventID = evTakeover
	ev.Grave = graveToma
	ev.Estado = http.StatusOK
	s.reg.escribir(ev)
	pet.soltar()
	s.sesionWebUI(w, hecha)
}

// webuiSignin: POST /api/v1/auths/signin. Solo entra la IP que reclamó, con
// el correo y la contraseña que eligió.
func (s *servidor) webuiSignin(w http.ResponseWriter, r *http.Request) {
	d := deCtx(r.Context())
	if !s.metodoAPI(w, d, r, http.MethodPost) {
		return
	}
	var p pideCuenta
	pet, ok := s.leer(w, r, d, evConsoleLogin, &p, true)
	if !ok {
		return
	}
	defer pet.soltar()
	if pet.err != nil {
		pet.soltar()
		s.descubre(d, r, http.StatusBadRequest, "")
		errorDetalle(w, http.StatusBadRequest, "There was an error parsing the body")
		return
	}
	h := huellaClave(p.Password)
	correo := strings.ToLower(strings.TrimSpace(p.Email))
	var v visitante
	entra := false
	s.vis.con(d.ip, s.reloj(), func(x *visitante) {
		entra = x.reclamada && x.usuario == recortar(correo, maxCodUsuario) &&
			subtle.ConstantTimeCompare(h[:], x.huellaPwd[:]) == 1
		v = *x
	})
	ev := s.base(evConsoleLogin, d, r)
	ev.API = "openwebui"
	ev.Usuario = recortar(strings.TrimSpace(p.Email), maxCodUsuario)
	ev.Password = recortar(p.Password, maxCodClave)
	ev.Aceptada = siNo(entra)
	ev.Estado = http.StatusOK
	if !entra {
		ev.Estado = http.StatusBadRequest
	}
	s.reg.escribir(ev)
	pet.soltar()
	if !entra {
		errorDetalle(w, http.StatusBadRequest,
			"The email or password provided is incorrect. Please check for typos and try logging in again.")
		return
	}
	s.sesionWebUI(w, v)
}

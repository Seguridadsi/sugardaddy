// SPDX-License-Identifier: AGPL-3.0-only

package toque

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

func hostPuerto(t *testing.T, url string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(url, "http://"), "https://"))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

func TestValida(t *testing.T) {
	for _, c := range []struct {
		f  *plan.ToqueManifiesto
		ok bool
	}{
		{nil, true},
		{&plan.ToqueManifiesto{Protocolo: "http"}, true},
		{&plan.ToqueManifiesto{Protocolo: "https", Ruta: "/api/version?x=1"}, true},
		{&plan.ToqueManifiesto{Protocolo: "http", Ruta: "/a b"}, false},
		{&plan.ToqueManifiesto{Protocolo: "http", Ruta: "/\r\nX: y"}, false},
		{&plan.ToqueManifiesto{Protocolo: "http", Ruta: "sin-barra"}, false},
		{&plan.ToqueManifiesto{Protocolo: "dns", Ruta: "/"}, false},
		{&plan.ToqueManifiesto{Protocolo: "tls"}, true},
		{&plan.ToqueManifiesto{Protocolo: "smb"}, false},
	} {
		if Valida(c.f) != c.ok {
			t.Errorf("Valida(%+v) = %v", c.f, !c.ok)
		}
	}
}

// El GET llega con su ruta, sin credenciales, y el puerto local se da antes de pedir.
func TestHTTP(t *testing.T) {
	pedidos := make(chan *http.Request, 1)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { pedidos <- r }))
	defer s.Close()
	h, p := hostPuerto(t, s.URL)
	local := 0
	if err := Tocar(context.Background(), &plan.ToqueManifiesto{Protocolo: "http", Ruta: "/api/version"}, h, p, func(n int) { local = n }); err != nil {
		t.Fatal(err)
	}
	r := <-pedidos
	if r.Method != http.MethodGet || r.URL.RequestURI() != "/api/version" || r.Header.Get("Authorization") != "" || r.UserAgent() != agente {
		t.Fatalf("petición inesperada: %s %s %v", r.Method, r.URL, r.Header)
	}
	if _, rp, _ := net.SplitHostPort(r.RemoteAddr); rp != strconv.Itoa(local) {
		t.Fatalf("puerto local %d, la trampa vio %s", local, r.RemoteAddr)
	}
}

func TestHTTPS(t *testing.T) {
	pedidos := make(chan string, 1)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { pedidos <- r.URL.Path }))
	defer s.Close()
	h, p := hostPuerto(t, s.URL)
	if err := Tocar(context.Background(), &plan.ToqueManifiesto{Protocolo: "https"}, h, p, nil); err != nil {
		t.Fatal(err)
	}
	if r := <-pedidos; r != "/" {
		t.Fatalf("ruta %q", r)
	}
}

// tls: solo el saludo; contra algo que no habla TLS, ErrTLS.
func TestTLS(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer s.Close()
	h, p := hostPuerto(t, s.URL)
	if err := Tocar(context.Background(), &plan.ToqueManifiesto{Protocolo: "tls"}, h, p, nil); err != nil {
		t.Fatal(err)
	}
	claro := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer claro.Close()
	h, p = hostPuerto(t, claro.URL)
	if err := Tocar(context.Background(), &plan.ToqueManifiesto{Protocolo: "tls"}, h, p, nil); !errors.Is(err, ErrTLS) {
		t.Fatalf("contra HTTP claro: %v", err)
	}
}

// dns: una consulta A de sugardaddy-healthcheck.invalid por TCP, con su longitud delante.
func TestDNS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	recibida := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		var n uint16
		if binary.Read(r, binary.BigEndian, &n) != nil {
			return
		}
		m := make([]byte, n)
		_, _ = io.ReadFull(r, m)
		recibida <- m
	}()
	_, p := hostPuerto(t, "http://"+ln.Addr().String())
	if err := Tocar(context.Background(), &plan.ToqueManifiesto{Protocolo: "dns"}, "127.0.0.1", p, nil); err != nil {
		t.Fatal(err)
	}
	m := <-recibida
	if len(m) < 12 || binary.BigEndian.Uint16(m[4:6]) != 1 {
		t.Fatalf("cabecera: %x", m)
	}
	if !strings.Contains(string(m[12:]), "\x16sugardaddy-healthcheck\x07invalid\x00\x00\x01\x00\x01") {
		t.Fatalf("pregunta: %q", m[12:])
	}
}

// Sin forma: conecta y cuelga; un puerto cerrado es error.
func TestTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p := hostPuerto(t, "http://"+ln.Addr().String())
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	if err := Tocar(context.Background(), nil, "127.0.0.1", p, nil); err != nil {
		t.Fatal(err)
	}
	ln.Close()
	if err := Tocar(context.Background(), nil, "127.0.0.1", p, nil); err == nil {
		t.Fatal("un puerto cerrado no es error")
	}
}

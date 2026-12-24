// SPDX-License-Identifier: AGPL-3.0-only

// Package toque hace la petición inocua con la que el sensor toca una trampa en
// «Prueba mi detección» y en el canario (cmd/sensor/toques.go, docs/diseno/salud.md),
// y con la que el banco de pruebas comprueba que ese toque da evento
// (cmd/probartrampa).
//
// Sin forma, abre y cierra una conexión TCP: es el «nc -vz» del «Probar» genérico
// y basta a la trampa que apunta la conexión o habla primero. La que solo apunta
// algo con una petición de su protocolo declara en su manifiesto
// (contenedor.toque) cuál: un GET por HTTP o HTTPS, el saludo TLS o una consulta
// DNS por TCP. Nada lleva credenciales ni cuerpo, y lo que se lee de la
// respuesta se tira: solo importa que la trampa lo apunte. Que su evento no
// cuente como ataque lo decide el sensor al marcarlo con el código de la prueba.
package toque

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

const (
	// Hasta cuándo se le da a conectar.
	Plazo = 5 * time.Second
	// Lo que se aguanta abierta la conexión TCP sin más: una trampa que habla
	// primero ya ha visto la conexión. Es lo que tardaría un «nc -vz».
	abierto = 300 * time.Millisecond
	// Lo que se espera a la respuesta de una petición (y al saludo TLS). Una
	// trampa que retiene (tarpit) no la da: se cuelga igual, la petición ya
	// llegó entera.
	respuesta = 3 * time.Second
	// Lo que se lee de la respuesta, como mucho: solo hace falta saber que contestó.
	leerMax = 4096
	// Quién pide, en la cabecera User-Agent. Sin herramienta de ataque que lo parezca.
	agente = "Sugardaddy-healthcheck/1.0"
	// El nombre de la consulta DNS: de .invalid (RFC 6761), que no existe en ningún sitio.
	nombreDNS = "sugardaddy-healthcheck.invalid"
)

// ErrTLS: se conectó, pero el saludo TLS no salió. Lo dice motivo.
var ErrTLS = errors.New("tls handshake failed")

// Valida dice si el sensor sabe hacer esa forma. nil vale: TCP sin más.
func Valida(f *plan.ToqueManifiesto) bool {
	if f == nil {
		return true
	}
	switch f.Protocolo {
	case "http", "https":
		return f.Ruta == "" || rutaValida(f.Ruta)
	case "tls", "dns":
		return f.Ruta == ""
	}
	return false
}

// rutaValida: como el esquema del manifiesto, ^/[!-~]{0,199}$. Nada que rompa
// la línea de la petición.
func rutaValida(r string) bool {
	if len(r) < 1 || len(r) > 200 || r[0] != '/' {
		return false
	}
	for i := 0; i < len(r); i++ {
		if r[i] < '!' || r[i] > '~' {
			return false
		}
	}
	return true
}

// Tocar conecta a direccion:puerto y hace la petición de la forma. conectado
// recibe el puerto local en cuanto hay conexión, antes de mandar nada: la
// trampa puede escribir su evento antes de que Tocar vuelva. Devuelve error
// solo si no hubo conexión o no salió la petición; que la trampa no conteste
// no lo es.
func Tocar(ctx context.Context, f *plan.ToqueManifiesto, direccion string, puerto int, conectado func(puertoLocal int)) error {
	if !Valida(f) {
		return fmt.Errorf("unknown touch %q", f.Protocolo)
	}
	d := net.Dialer{Timeout: Plazo}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(direccion, strconv.Itoa(puerto)))
	if err != nil {
		return err
	}
	defer c.Close()
	if l, ok := c.LocalAddr().(*net.TCPAddr); ok && conectado != nil {
		conectado(l.Port)
	}
	if f == nil {
		time.Sleep(abierto)
		return nil
	}
	_ = c.SetDeadline(time.Now().Add(respuesta))
	switch f.Protocolo {
	case "http":
		return pedirHTTP(c, f.Ruta, direccion, puerto)
	case "https", "tls":
		// La trampa se presenta con un certificado propio, sin CA de nadie: lo
		// que se comprueba es que contesta y apunta, no quién es.
		t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, ServerName: sni(direccion)})
		if err := t.HandshakeContext(ctx); err != nil {
			return ErrTLS
		}
		defer t.Close()
		if f.Protocolo == "tls" {
			return nil
		}
		return pedirHTTP(t, f.Ruta, direccion, puerto)
	case "dns":
		return consultarDNS(c)
	}
	return nil
}

// sni: el nombre del saludo, solo si la dirección es un nombre (una IP no va en el SNI).
func sni(direccion string) string {
	if net.ParseIP(direccion) != nil {
		return ""
	}
	return direccion
}

// pedirHTTP manda un GET sin cuerpo ni credenciales y lee el principio de la respuesta.
func pedirHTTP(c io.ReadWriter, ruta, direccion string, puerto int) error {
	if ruta == "" {
		ruta = "/"
	}
	host := net.JoinHostPort(direccion, strconv.Itoa(puerto))
	pedido := "GET " + ruta + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: " + agente +
		"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(c, pedido); err != nil {
		return err
	}
	leer(c)
	return nil
}

// consultarDNS manda por TCP (RFC 1035 §4.2.2: dos bytes de longitud delante)
// una consulta A de un nombre que no existe, y lee el principio de la respuesta.
func consultarDNS(c io.ReadWriter) error {
	if _, err := c.Write(ConsultaDNS()); err != nil {
		return err
	}
	leer(c)
	return nil
}

// ConsultaDNS: la consulta, ya con su longitud delante, con un id al azar.
func ConsultaDNS() []byte {
	var m []byte
	id := make([]byte, 2)
	_, _ = rand.Read(id)
	m = append(m, id...)
	// RD encendido; una pregunta, sin respuestas ni adicionales.
	m = append(m, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, etiqueta := range strings.Split(nombreDNS, ".") {
		m = append(m, byte(len(etiqueta)))
		m = append(m, etiqueta...)
	}
	m = append(m, 0)
	m = append(m, 0, 1, 0, 1) // A, IN
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...)
}

// leer espera el principio de la respuesta, hasta el plazo de la conexión.
func leer(c io.Reader) {
	b := make([]byte, leerMax)
	_, _ = c.Read(b)
}

// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	crand "crypto/rand"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Topes, ya escapados en JSON, de lo que el atacante decide en cada línea del
// registro. Así una línea nunca pasa de unos 8 KB, mande lo que mande. La
// clave probada va completa salvo que pase de maxCodClave (una clave de
// verdad no llega ni a la décima parte: lo que pasa de ahí es basura).
const (
	maxCodRuta      = 512
	maxCodConsulta  = 512
	maxCodUserAgent = 256
	maxCodModelo    = 256
	maxCodPrompt    = 2048
	maxCodSistema   = 512
	maxCodUsuario   = 128
	maxCodClave     = 2048
	maxCodDestino   = 256
	maxCodDigest    = 160
	maxCodMetodo    = 16
	maxCodOrigen    = 256
)

// prefijo: los primeros n bytes de s, en memoria propia si hay que recortar
// (un s[:n] retendría el texto entero del que sale).
func prefijo(s string, n int) string {
	if n < 0 || len(s) <= n {
		return s
	}
	return strings.Clone(s[:n])
}

// recortar deja s en lo que cabe en max bytes escapados y en memoria propia.
func recortar(s string, max int) string {
	return strings.Clone(recortarCodificado(prefijo(s, max), max))
}

// claveIP es la clave con la que se cuentan los topes de un origen: la IP, o
// su /64 si es IPv6 (quien tiene una IPv6 suele tener el /64 entero y podría
// saltarse los topes cambiando de dirección).
func claveIP(ip string) string {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// origen saca la IP y el puerto de una dirección remota.
func origen(a net.Addr) (string, int) {
	if t, ok := a.(*net.TCPAddr); ok {
		ip := t.IP
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		return ip.String(), t.Port
	}
	host, port, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String(), 0
	}
	p, _ := strconv.Atoi(port)
	return host, p
}

// recortarCodificado devuelve el prefijo más largo de s que, escapado en JSON,
// no pasa de max bytes, sin partir un carácter. Cuenta por lo alto lo que
// ocupa cada escape (\u00XX, � por cada byte que no es UTF-8).
func recortarCodificado(s string, max int) string {
	coste := 0
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		c := n
		switch {
		case r == utf8.RuneError && n == 1:
			c = 6
		case r == '"' || r == '\\' || r == '\n' || r == '\r' || r == '\t':
			c = 2
		case r < 0x20 || r == ' ' || r == ' ':
			c = 6
		}
		if coste+c > max {
			return s[:i]
		}
		coste += c
		i += n
	}
	return s
}

// aleatorioHex: n bytes de crypto/rand en hexadecimal.
func aleatorioHex(n int) string {
	b := make([]byte, n)
	_, _ = crand.Read(b)
	return hex.EncodeToString(b)
}

// nuevaSesion: 64 bits al azar, uno por conexión TCP.
func nuevaSesion() string { return aleatorioHex(8) }

// siNo pasa un booleano al texto que va al registro.
func siNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

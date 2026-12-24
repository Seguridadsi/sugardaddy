// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"os"
	"slices"
	"strings"
	"testing"
)

func firmar(t *testing.T, priv ed25519.PrivateKey, texto string) ReleaseFirmada {
	t.Helper()
	return ReleaseFirmada{Release: texto, Firma: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(texto)))}
}

func TestVerificar(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otra, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	clave, err := ClavePublica(base64.StdEncoding.EncodeToString(der))
	if err != nil {
		t.Fatal(err)
	}
	buena := `{"version":"0.3.0","publicada":"2026-10-13T00:00:00Z","notas":"x","servicios":{"consola":"ghcr.io/seguridadsi/consola@sha256:` + strings.Repeat("a", 64) + `"}}`

	if _, err := Verificar(Confianza{Legado: clave}, firmar(t, priv, buena)); err != nil {
		t.Fatalf("una versión bien firmada debería pasar: %v", err)
	}
	if _, err := Verificar(Confianza{Legado: clave}, firmar(t, otra, buena)); err == nil {
		t.Fatal("firmada con otra clave no debería pasar")
	}
	tocada := firmar(t, priv, buena)
	tocada.Release = strings.Replace(tocada.Release, "aaaa", "bbbb", 1)
	if _, err := Verificar(Confianza{Legado: clave}, tocada); err == nil {
		t.Fatal("una versión cambiada tras firmar no debería pasar")
	}
	// Lo que este actualizador no conoce se ignora: una versión que trae el instalador
	// (docs/diseno/instalador-verificado.md) la aceptan también los actualizadores de antes.
	conInstalador := strings.TrimSuffix(buena, "}") + `,"instalador":{"huellas":"v1;instalar.sh=` + strings.Repeat("0", 64) + `","ficheros":{"instalar.sh":"#!/bin/sh\n"},"etapa1":{"texto":"#!/usr/bin/env bash\n","firmas":[]}}}`
	if _, err := Verificar(Confianza{Legado: clave}, firmar(t, priv, conInstalador)); err != nil {
		t.Fatalf("una versión con instalador debería pasar: %v", err)
	}
	sinDigest := strings.Replace(buena, "@sha256:"+strings.Repeat("a", 64), ":latest", 1)
	if _, err := Verificar(Confianza{Legado: clave}, firmar(t, priv, sinDigest)); err == nil {
		t.Fatal("una imagen por etiqueta no debería pasar aunque esté firmada")
	}
}

func TestEscribirVersiones(t *testing.T) {
	ruta := t.TempDir() + "/versiones.env"
	err := EscribirVersiones(ruta, Release{Version: "0.4.1", Servicios: map[string]string{"sensor": "s@sha256:1", "consola": "c@sha256:2"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(ruta)
	if !strings.Contains(string(b), "SUGARDADDY_VERSION=0.4.1\nCONSOLA_IMAGEN=c@sha256:2\nSENSOR_IMAGEN=s@sha256:1\n") {
		t.Fatalf("contenido inesperado:\n%s", b)
	}
	if ConfiguracionAplicada(ruta) != "" {
		t.Fatal("sin configuración no se apunta ninguna")
	}
	_ = EscribirVersiones(ruta, Release{Version: "0.12.0", Servicios: map[string]string{"sensor": "s@sha256:1"}, Actualizador: "a@sha256:3"}, true)
	b, _ = os.ReadFile(ruta)
	if !strings.Contains(string(b), "ACTUALIZADOR_IMAGEN=a@sha256:3\n") || ConfiguracionAplicada(ruta) != "0.12.0" {
		t.Fatalf("falta el actualizador o la configuración:\n%s", b)
	}
}

func TestVerificarUrgente(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	clave, _ := ClavePublica(base64.StdEncoding.EncodeToString(der))
	img := `"servicios":{"consola":"ghcr.io/seguridadsi/consola@sha256:` + strings.Repeat("a", 64) + `"}`
	r, err := Verificar(Confianza{Legado: clave}, firmar(t, priv, `{"version":"0.3.0","publicada":"2026-10-13T00:00:00Z","notas":"x",`+img+`,"urgente":true}`))
	if err != nil || !r.Urgente {
		t.Fatalf("urgente firmada: %v %+v", err, r.Urgente)
	}
	if _, err := Verificar(Confianza{Legado: clave}, firmar(t, priv, `{"version":"0.3.0","publicada":"2026-10-13T00:00:00Z","notas":"x",`+img+`,"Urgente":true}`)); err == nil {
		t.Fatal("«Urgente» con mayúscula no debería pasar")
	}
	if _, err := Verificar(Confianza{Legado: clave}, firmar(t, priv, `{"version":"0.3.0","publicada":"2026-10-13T00:00:00Z","notas":"x",`+img+`,"urgente":"si"}`)); err == nil {
		t.Fatal("urgente que no es booleano no debería pasar")
	}
}

func TestValidarSeccomp(t *testing.T) {
	if err := validarSeccomp(map[string]map[string][]string{"redis": {"amd64": {"read", "epoll_pwait"}}}); err != nil {
		t.Fatal(err)
	}
	if err := validarSeccomp(nil); err != nil {
		t.Fatal(err)
	}
	for _, s := range []map[string]map[string][]string{
		{"redis": {}},
		{"redis": {"amd64": {}}},
		{"redis": {"riscv64": {"read"}}},
		{"redis": {"amd64": {"Read"}}},
		{"../x": {"amd64": {"read"}}},
	} {
		if validarSeccomp(s) == nil {
			t.Errorf("%v tendría que fallar", s)
		}
	}
}

func TestSeccompCompacto(t *testing.T) {
	a := map[string][]string{"amd64": {"read", "write"}}
	b := map[string][]string{"amd64": {"read"}, "arm64": {"read"}}
	listas := []map[string][]string{b, a}
	de := map[string]int{"cowrie": 0, "redis": 1, "web": 1}
	if err := validarSeccompCompacto(listas, de); err != nil {
		t.Fatal(err)
	}
	if err := validarSeccompCompacto(nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		l []map[string][]string
		d map[string]int
	}{
		{listas, nil},
		{nil, de},
		{listas, map[string]int{"web": 2}},
		{listas, map[string]int{"web": -1}},
		{listas, map[string]int{"../x": 0}},
		{[]map[string][]string{{"amd64": {"Read"}}}, map[string]int{"web": 0}},
	} {
		if validarSeccompCompacto(c.l, c.d) == nil {
			t.Errorf("%v %v tendría que fallar", c.l, c.d)
		}
	}
	r := Release{
		Seccomp:       map[string]map[string][]string{"viejo": {"amd64": {"read"}}, "web": {"amd64": {"open"}}},
		SeccompListas: listas,
		SeccompDe:     de,
	}
	if l := r.ListaSeccomp("web", "amd64"); !slices.Equal(l, []string{"read", "write"}) {
		t.Errorf("web: el compacto manda, salió %v", l)
	}
	if l := r.ListaSeccomp("viejo", "amd64"); !slices.Equal(l, []string{"read"}) {
		t.Errorf("viejo: sin compacto, la de seccomp; salió %v", l)
	}
	if l := r.ListaSeccomp("redis", "arm64"); l != nil {
		t.Errorf("redis arm64: no hay, salió %v", l)
	}
}

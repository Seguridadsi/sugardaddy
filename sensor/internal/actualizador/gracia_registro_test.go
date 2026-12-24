// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// Con el registro bien entra; lo que la copia pública dice que no está, nunca; lo que no se ha
// podido mirar, solo sin exigir o dentro de la gracia firmada en la marca, y con aviso.
func TestDecidirRegistro(t *testing.T) {
	ahora := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dentro, fuera := ahora.Add(time.Hour), ahora.Add(-time.Hour)
	casos := []struct {
		nombre          string
		estado          string
		exigir          bool
		gracia          time.Time
		instalar, aviso bool
	}{
		{"incluida", RegistroIncluida, true, time.Time{}, true, false},
		{"ausente, aun en gracia", RegistroAusente, true, dentro, false, true},
		{"ausente sin exigir", RegistroAusente, false, time.Time{}, false, true},
		{"sin prueba, fuera de plazo", RegistroSinPrueba, true, fuera, false, true},
		{"sin prueba, sin gracia", RegistroSinPrueba, true, time.Time{}, false, true},
		{"sin prueba, en gracia", RegistroSinPrueba, true, dentro, true, true},
		{"sin prueba sin exigir", RegistroSinPrueba, false, time.Time{}, true, true},
	}
	for _, c := range casos {
		i, a := DecidirRegistro(c.estado, c.exigir, c.gracia, ahora)
		if i != c.instalar || a != c.aviso {
			t.Errorf("%s: instalar=%v aviso=%v", c.nombre, i, a)
		}
	}
}

func TestExigirRegistroPorEdicion(t *testing.T) {
	if !ExigirRegistro("", "cloud") || ExigirRegistro("", "community") || ExigirRegistro("", "") {
		t.Fatal("sin variable: Cloud exige, Community no")
	}
	if ExigirRegistro("0", "cloud") || !ExigirRegistro("1", "community") {
		t.Fatal("la variable manda")
	}
}

// La gracia sale de la marca cuya cabeza contaba (emitida + graciaRegistroHoras), solo cuando
// la prueba no se pudo bajar. Una marca con más gracia del máximo no vale.
func TestGraciaRegistroDeLaMarca(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	clave := base64.StdEncoding.EncodeToString(der)
	emitida := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	firmar := func(gracia int, registro *CabezaRegistro) MarcaFirmada {
		b, _ := json.Marshal(Marca{Tipo: "marca", Version: 1, Emitida: emitida.Format(time.RFC3339),
			Caduca: emitida.Add(5 * 24 * time.Hour).Format(time.RFC3339), PlazoHoras: 168,
			Ultimas: map[string]UltimaVersion{}, Registro: registro, GraciaRegistroHoras: gracia})
		return MarcaFirmada{Marca: string(b), Firma: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, b))}
	}
	cabeza := &CabezaRegistro{Tamano: 3, Raiz: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
	if _, err := VerificarMarca(Confianza{}, []string{clave}, "cloud", firmar(graciaRegistroMaxHoras+1, cabeza), emitida); err == nil {
		t.Fatal("una gracia de más del máximo no vale")
	}
	ctx := context.Background()
	vigiaCon := func(f MarcaFirmada) *Vigia {
		v := &Vigia{Estatica: "http://127.0.0.1:1/t", Fuera: &http.Client{Timeout: time.Second},
			Dir: t.TempDir(), Marcas: []string{clave}, Edicion: "cloud"}
		m, err := VerificarMarca(Confianza{}, []string{clave}, "cloud", f, emitida)
		if err != nil {
			t.Fatal(err)
		}
		m.Origen = "panel"
		v.actual = &m
		return v
	}
	ahora := emitida.Add(2 * time.Hour)
	// Sin red, con 24 h de gracia firmadas: hasta emitida + 24 h.
	v := vigiaCon(firmar(24, cabeza))
	if e, _ := v.ComprobarRegistro(ctx, "cloud", `{"version":"1.2.3"}`, ahora); e != RegistroSinPrueba {
		t.Fatalf("sin red: %s", e)
	}
	if g := v.GraciaRegistroHasta(); !g.Equal(emitida.Add(24 * time.Hour)) {
		t.Fatalf("gracia: %v", g)
	}
	if i, a := DecidirRegistro(RegistroSinPrueba, true, v.GraciaRegistroHasta(), ahora); !i || !a {
		t.Fatal("dentro del plazo entra con aviso")
	}
	if i, _ := DecidirRegistro(RegistroSinPrueba, true, v.GraciaRegistroHasta(), emitida.Add(25*time.Hour)); i {
		t.Fatal("fuera del plazo no entra")
	}
	// Una marca sin el campo no da gracia.
	v = vigiaCon(firmar(0, cabeza))
	_, _ = v.ComprobarRegistro(ctx, "cloud", `{"version":"1.2.3"}`, ahora)
	if i, _ := DecidirRegistro(RegistroSinPrueba, true, v.GraciaRegistroHasta(), ahora); i {
		t.Fatal("sin gracia firmada no entra")
	}
	// Sin cabeza en ninguna marca: no hay de dónde contar.
	v = vigiaCon(firmar(24, nil))
	if e, _ := v.ComprobarRegistro(ctx, "cloud", `{"version":"1.2.3"}`, ahora); e != RegistroSinPrueba || !v.GraciaRegistroHasta().IsZero() {
		t.Fatalf("sin cabeza: %s %v", e, v.GraciaRegistroHasta())
	}
}

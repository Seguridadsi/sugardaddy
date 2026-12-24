// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func lineaDe(t *testing.T, e EntradaRegistro) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Un registro de dos entradas (una licencia y una delegación): cada prueba vale solo para su
// tipo y su texto.
func TestDocumentoEnRegistro(t *testing.T) {
	licencia, delegacion := `{"tipo":"licencia","cliente":"x"}`, `{"tipo":"delegacion-catalogo"}`
	lineas := []string{
		lineaDe(t, EntradaRegistro{N: 0, Tipo: TipoLicencia, Huella: HuellaTexto(licencia), Clave: "0123456789abcdef", Cuando: "2026-11-25T00:00:00Z"}),
		lineaDe(t, EntradaRegistro{N: 1, Tipo: TipoDelegacion, Huella: HuellaTexto(delegacion), Clave: "0123456789abcdef", Cuando: "2026-11-25T00:00:00Z"}),
	}
	cabeza := CabezaRegistro{Tamano: 2, Raiz: hex.EncodeToString(RaizDe(lineas))}
	p0 := PruebaRegistro{Entrada: lineas[0], Indice: 0, Tamano: 2, Ruta: []string{hex.EncodeToString(hojaDe(lineas[1]))}}
	p1 := PruebaRegistro{Entrada: lineas[1], Indice: 1, Tamano: 2, Ruta: []string{hex.EncodeToString(hojaDe(lineas[0]))}}
	if !DocumentoEnRegistro(TipoLicencia, licencia, cabeza, p0) || !DocumentoEnRegistro(TipoDelegacion, delegacion, cabeza, p1) {
		t.Fatal("both documents are in the log")
	}
	if DocumentoEnRegistro(TipoDelegacion, licencia, cabeza, p0) {
		t.Fatal("the proof of a license does not cover a certificate")
	}
	if DocumentoEnRegistro(TipoLicencia, licencia+" ", cabeza, p0) {
		t.Fatal("another text is not covered")
	}
	if DocumentoEnRegistro(TipoLicencia, licencia, CabezaRegistro{Tamano: 2, Raiz: strings.Repeat("0", 64)}, p0) {
		t.Fatal("another head is not covered")
	}
}

// La licencia de la consola: se mira y se le dice qué deja de valer con la política.
func TestDocumentosNodo(t *testing.T) {
	v, ahora := leerVectorTransparencia(t)
	estatica := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/t/marca.json" {
			_ = json.NewEncoder(w).Encode(v.Marca)
			return
		}
		w.WriteHeader(404)
	}))
	defer estatica.Close()
	var recibido struct{ Documentos []VeredictoDocumento }
	consola := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&recibido)
			return
		}
		_, _ = w.Write([]byte(`{"documentos":[{"tipo":"licencia","texto":"{\"l\":1}"},{"tipo":"version","texto":"x"}]}`))
	}))
	defer consola.Close()
	vg := &Vigia{Estatica: estatica.URL + "/t", Fuera: estatica.Client(), Dir: t.TempDir(),
		Marcas: []string{v.Marcas}, Edicion: "cloud"}
	pol := PoliticaDocumentos{}
	d := &DocumentosNodo{URL: consola.URL, Token: "tok", HTTP: consola.Client(), Vigia: vg,
		Politica: func() PoliticaDocumentos { return pol }}
	aviso, err := d.Vuelta(context.Background(), ahora)
	if err != nil || !strings.Contains(aviso, "license") || strings.Contains(aviso, "not accepted") {
		t.Fatalf("warns without blocking: %v %q", err, aviso)
	}
	if len(recibido.Documentos) != 1 || recibido.Documentos[0].Estado != RegistroAusente || recibido.Documentos[0].Bloquear ||
		recibido.Documentos[0].Huella != HuellaTexto(`{"l":1}`) {
		t.Fatalf("only the license, absent and not blocked: %+v", recibido)
	}
	pol.Exigir = true
	if aviso, _ := d.Vuelta(context.Background(), ahora); !strings.Contains(aviso, "not accepted") || !recibido.Documentos[0].Bloquear {
		t.Fatalf("enforced, it is blocked: %q %+v", aviso, recibido)
	}
	// Una consola anterior, sin la ruta: nada.
	viejo := httptest.NewServer(http.NotFoundHandler())
	defer viejo.Close()
	d.URL, d.HTTP = viejo.URL, viejo.Client()
	if aviso, err := d.Vuelta(context.Background(), ahora); err != nil || aviso != "" {
		t.Fatalf("an older console: %v %q", err, aviso)
	}
}

func TestPoliticaDocumentos(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	avisa := PoliticaDocumentosDe(get(nil))
	exige := PoliticaDocumentosDe(get(map[string]string{VariableExigirDocumentos: "1"}))
	todo := PoliticaDocumentosDe(get(map[string]string{VariableExigirDocumentos: "1", VariableExigirSinRed: "1"}))
	for _, c := range []struct {
		p      PoliticaDocumentos
		estado string
		bloq   bool
	}{
		{avisa, RegistroAusente, false}, {avisa, RegistroSinPrueba, false},
		{exige, RegistroAusente, true}, {exige, RegistroSinPrueba, false}, {exige, RegistroIncluida, false}, {exige, RegistroSinRegistro, false},
		{todo, RegistroSinPrueba, true},
	} {
		if c.p.Bloquea(c.estado) != c.bloq {
			t.Errorf("%+v %s: expected %v", c.p, c.estado, c.bloq)
		}
	}
}

// Con la copia estática del vector común: la prueba de una versión no sirve para un documento
// de otro tipo, y lo que no está se dice y se recuerda en el aviso.
func TestComprobarDocumento(t *testing.T) {
	v, ahora := leerVectorTransparencia(t)
	huellaVieja := sha256.Sum256([]byte(v.VersionVieja))
	pedidas := 0
	estatica := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/t/marca.json":
			_ = json.NewEncoder(w).Encode(v.Marca)
		case "/t/pruebas/" + hex.EncodeToString(huellaVieja[:]) + ".json":
			pedidas++
			_ = json.NewEncoder(w).Encode(v.PruebaVieja)
		default:
			pedidas++
			w.WriteHeader(404)
		}
	}))
	defer estatica.Close()
	vg := &Vigia{Estatica: estatica.URL + "/t", Fuera: estatica.Client(), Dir: t.TempDir(),
		Marcas: []string{v.Marcas}, Edicion: "cloud"}
	ctx := context.Background()
	if e, d := vg.ComprobarDocumento(ctx, TipoVersion, v.VersionVieja, ahora); e != RegistroIncluida {
		t.Fatalf("the generic path finds a version: %s %s", e, d)
	}
	if e, _ := vg.ComprobarDocumento(ctx, TipoLicencia, v.VersionVieja, ahora); e != RegistroAusente {
		t.Fatalf("a version's proof is not a license's: %s", e)
	}
	e, d := vg.ComprobarDocumento(ctx, TipoLicencia, `{"tipo":"licencia"}`, ahora)
	if e != RegistroAusente || !strings.Contains(d, "license") {
		t.Fatalf("an absent license: %s %q", e, d)
	}
	antes := pedidas
	vg.ComprobarDocumento(ctx, TipoLicencia, `{"tipo":"licencia"}`, ahora)
	vg.ComprobarDocumento(ctx, TipoVersion, v.VersionVieja, ahora)
	if pedidas != antes {
		t.Fatal("it must not ask the public copy again within 10 minutes")
	}
	vg.AvisarDocumentos(d)
	if s, _ := vg.Vuelta(ctx, ahora); !strings.Contains(s.Registro, "license") {
		t.Fatalf("the warning goes to the console: %q", s.Registro)
	}
	vg.AvisarDocumentos("")
	if s, _ := vg.Vuelta(ctx, ahora); s.Registro != "" {
		t.Fatalf("and goes away: %q", s.Registro)
	}
}

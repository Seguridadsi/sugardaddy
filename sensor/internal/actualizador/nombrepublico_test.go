// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

const nombreDePrueba = "abcdefghijkl.nodos.seguridadsi.com"

// certificadoPublico firma, con una CA de prueba, un certificado para nombre con
// la clave dada. Devuelve el PEM con la cadena (hoja + CA).
func certificadoPublico(t *testing.T, nombre string, clave *ecdsa.PrivateKey, desde, hasta time.Time) []byte {
	t.Helper()
	claveCA, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Prueba R1"},
		NotBefore: desde.Add(-time.Hour), NotAfter: hasta.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	derCA, err := x509.CreateCertificate(rand.Reader, ca, ca, &claveCA.PublicKey, claveCA)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(derCA)
	hoja := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{nombre},
		NotBefore: desde, NotAfter: hasta, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, hoja, ca, &clave.PublicKey, claveCA)
	if err != nil {
		t.Fatal(err)
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derCA})...)
}

// nodoPublico: una carpeta de nodo con .env, versiones.env y la clave del nombre público.
func nodoPublico(t *testing.T, env string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("POSTGRES_PASSWORD=\"no-tocar\"\nCONSOLA_DOMINIO=consola.aldanza.local\n"+env), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "versiones.env"), []byte("ACTUALIZADOR_IMAGEN=r/actualizador@sha256:1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "compose.yml"), []byte("services: {}\n"), 0o644)
	clave, _, err := AsegurarClavePublico(filepath.Join(dir, FicheroClavePublico))
	if err != nil {
		t.Fatal(err)
	}
	return dir, clave
}

// consolaPublica hace de consola: GET con el estado, POST con lo que diga contestar.
type consolaPublica struct {
	mu        sync.Mutex
	activo    bool
	nombre    string
	gets      int
	posts     []map[string]string
	contestar func(n int, csr *x509.CertificateRequest) (int, any)
}

func (c *consolaPublica) servidor(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/actualizador/nombre-publico" || r.Header.Get("Authorization") != "Bearer token" {
			http.NotFound(w, r)
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.Method == http.MethodGet {
			c.gets++
			_ = json.NewEncoder(w).Encode(map[string]any{"activo": c.activo, "nombre": c.nombre})
			return
		}
		var cuerpo map[string]string
		_ = json.NewDecoder(r.Body).Decode(&cuerpo)
		c.posts = append(c.posts, cuerpo)
		b, _ := pem.Decode([]byte(cuerpo["csr"]))
		if b == nil {
			t.Error("the POST must carry a PEM CSR")
			w.WriteHeader(400)
			return
		}
		csr, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != c.nombre {
			t.Errorf("bad CSR: %v %v", err, csr.DNSNames)
		}
		codigo, resp := c.contestar(len(c.posts), csr)
		w.WriteHeader(codigo)
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func nombrePublicoDePrueba(srv *httptest.Server, dir string, lanzar func(context.Context, PedidoPublico) ResultadoCA) *NombrePublico {
	return &NombrePublico{Consola: srv.URL, Token: "token", HTTP: srv.Client(), Local: dir, Anfitrion: "/opt/sugardaddy",
		Proyecto: "sugardaddy", Lanzar: lanzar, Pausa: time.Millisecond}
}

func TestAsegurarClavePublico(t *testing.T) {
	ruta := filepath.Join(t.TempDir(), FicheroClavePublico)
	k, nueva, err := AsegurarClavePublico(ruta)
	if err != nil || !nueva || k.Curve != elliptic.P256() {
		t.Fatalf("%v %v", nueva, err)
	}
	if fi, _ := os.Stat(ruta); fi.Mode().Perm() != 0o600 {
		t.Fatalf("the key must be 0600, it is %v", fi.Mode().Perm())
	}
	_ = os.Chmod(ruta, 0o644)
	k2, nueva, err := AsegurarClavePublico(ruta)
	if err != nil || nueva || !k2.Equal(k) {
		t.Fatal("the key that is there is kept")
	}
	if fi, _ := os.Stat(ruta); fi.Mode().Perm() != 0o600 {
		t.Fatal("the permissions go back to 0600")
	}
	// Una que no sirve se cambia; un enlace no se sigue.
	_ = os.WriteFile(ruta, []byte("basura"), 0o600)
	if k3, nueva, err := AsegurarClavePublico(ruta); err != nil || !nueva || k3.Equal(k) {
		t.Fatal("a broken key is replaced")
	}
	fuera := filepath.Join(t.TempDir(), "fuera")
	_ = os.WriteFile(fuera, []byte("no tocar"), 0o644)
	_ = os.Remove(ruta)
	_ = os.Symlink(fuera, ruta)
	if _, _, err := AsegurarClavePublico(ruta); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(fuera); string(b) != "no tocar" {
		t.Fatal("it must not write through a link")
	}
	if fi, _ := os.Lstat(ruta); !fi.Mode().IsRegular() {
		t.Fatal("the key is a regular file")
	}
}

func TestNombrePublicoValido(t *testing.T) {
	for _, n := range []string{nombreDePrueba, "a1b2.nodos.example.org"} {
		if !NombrePublicoValido(n) {
			t.Errorf("%s must be valid", n)
		}
	}
	for _, n := range []string{"", "localhost", "nodos.com", "ABC.nodos.seguridadsi.com", "a b.nodos.seguridadsi.com",
		"x.nodos.seguridadsi.com {\n}", "x.nodos.seguridadsi.com:443", "-x.nodos.seguridadsi.com", "{$CLAVE}.nodos.com"} {
		if NombrePublicoValido(n) {
			t.Errorf("%q must not be valid", n)
		}
	}
}

func TestNombrePublicoNoPideSiElQueHayVale(t *testing.T) {
	dir, clave := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	ahora := time.Now()
	actual := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Hour), ahora.Add(60*24*time.Hour))
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), actual, 0o644)
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
		t.Fatal("no new certificate is asked for")
		return 500, nil
	}}
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
	if err := n.Preparar(context.Background()); err != nil || n.Pendiente() != nil {
		t.Fatalf("%v %+v", err, n.Pendiente())
	}
	// Sin la variable en .env (una copia restaurada): solo hay que ponerla, sin pedir otro.
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("CONSOLA_DOMINIO=consola.aldanza.local\n"), 0o600)
	n = nombrePublicoDePrueba(c.servidor(t), dir, nil)
	if err := n.Preparar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := n.Pendiente(); p == nil || p.Nombre != nombreDePrueba || string(p.Certificado) != string(actual) {
		t.Fatalf("%+v", p)
	}
	// Y no se vuelve a preguntar hasta dentro de 12 h.
	if err := n.Preparar(context.Background()); err != nil || len(c.posts) != 0 {
		t.Fatal("nothing until it is due")
	}
}

func TestNombrePublicoPideSiCaducaPronto(t *testing.T) {
	dir, clave := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	ahora := time.Now()
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-60*24*time.Hour), ahora.Add(20*24*time.Hour)), 0o644)
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
		return 200, map[string]string{"nombre": nombreDePrueba, "certificado": string(nuevo)}
	}}
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
	if err := n.Preparar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := n.Pendiente(); p == nil || string(p.Certificado) != string(nuevo) || len(c.posts) != 1 {
		t.Fatalf("%+v %d", p, len(c.posts))
	}
}

func TestNombrePublicoRepiteMientrasEmite(t *testing.T) {
	dir, clave := nodoPublico(t, "")
	ahora := time.Now()
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(n int, csr *x509.CertificateRequest) (int, any) {
		if pub, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&clave.PublicKey) {
			t.Error("the CSR must carry the node key")
		}
		if n < 3 {
			return 202, map[string]any{"estado": "emitiendo", "reintentar": 5}
		}
		return 200, map[string]string{"nombre": nombreDePrueba, "certificado": string(nuevo), "caduca": "2027-03-01T00:00:00Z"}
	}}
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
	if err := n.Preparar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := n.Pendiente(); p == nil || p.Nombre != nombreDePrueba || len(c.posts) != 3 {
		t.Fatalf("%+v after %d POSTs", p, len(c.posts))
	}
	// Lanza el auxiliar con eso, y queda hecho.
	var lanzado PedidoPublico
	n.Lanzar = func(_ context.Context, p PedidoPublico) ResultadoCA {
		lanzado = p
		return ResultadoCA{Estado: CAAplicada, Detalle: "ok"}
	}
	if err := n.Aplicar(context.Background()); err != nil || lanzado.Imagen != "r/actualizador@sha256:1" || lanzado.Nombre != nombreDePrueba || n.Pendiente() != nil {
		t.Fatalf("%v %+v", err, lanzado)
	}
}

// Mientras el panel emite (hasta 8 minutos) se espera un plazo total de 10
// minutos, no un número de intentos; «reintentar» se acota entre 5 y 60 s.
func TestNombrePublicoEsperaLaEmisionConPlazo(t *testing.T) {
	dir, _ := nodoPublico(t, "")
	reintentar := 1
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
		return 202, map[string]any{"estado": "emitiendo", "reintentar": reintentar}
	}}
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil) // Pausa 1 ms: el plazo son 600 ms
	inicio := time.Now()
	err := n.Preparar(context.Background())
	if err == nil || n.Pendiente() != nil || !strings.Contains(err.Error(), "still being issued") {
		t.Fatalf("it must give up and try again later: %v", err)
	}
	// Con «reintentar» 1, se espera 5 (el mínimo): unos 120 pedidos en el plazo, no 10.
	if d := time.Since(inicio); d < 500*time.Millisecond || len(c.posts) <= 10 || len(c.posts) > 121 {
		t.Fatalf("%d POSTs in %v", len(c.posts), d)
	}
	// Con «reintentar» 600, se espera 60 (el máximo): unos 10 pedidos en el plazo (cada
	// petición HTTP gasta un poco del plazo, así que pueden ser algunos menos).
	dir, _ = nodoPublico(t, "")
	reintentar = 600
	c.posts = nil
	n = nombrePublicoDePrueba(c.servidor(t), dir, nil)
	if err := n.Preparar(context.Background()); err == nil || len(c.posts) < 7 || len(c.posts) > 10 {
		t.Fatalf("%v after %d POSTs", err, len(c.posts))
	}
}

// Encender, cambiar de nombre o apagar en la consola llega al nodo en la
// siguiente consulta (2 minutos), no a las 12 h.
func TestNombrePublicoAtiendeLosCambiosEnSeguida(t *testing.T) {
	dir, clave := nodoPublico(t, "")
	ahora := time.Now()
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := &consolaPublica{activo: false, contestar: func(int, *x509.CertificateRequest) (int, any) {
		return 200, map[string]string{"nombre": nombreDePrueba, "certificado": string(nuevo)}
	}}
	reloj := ahora
	n := nombrePublicoDePrueba(c.servidor(t), dir, func(context.Context, PedidoPublico) ResultadoCA {
		return ResultadoCA{Estado: CAAplicada}
	})
	n.Ahora = func() time.Time { return reloj }
	if err := n.Preparar(context.Background()); err != nil || n.Pendiente() != nil || c.gets != 1 {
		t.Fatalf("off: nothing to do (%v)", err)
	}
	// Se enciende: antes de 2 minutos ni se pregunta; a los 2, se pide el certificado.
	c.mu.Lock()
	c.activo, c.nombre = true, nombreDePrueba
	c.mu.Unlock()
	reloj = reloj.Add(time.Minute)
	_ = n.Preparar(context.Background())
	if c.gets != 1 || len(c.posts) != 0 {
		t.Fatal("not before 2 minutes")
	}
	reloj = reloj.Add(time.Minute)
	if err := n.Preparar(context.Background()); err != nil || len(c.posts) != 1 {
		t.Fatalf("turned on: asked at once (%v, %d POSTs)", err, len(c.posts))
	}
	if p := n.Pendiente(); p == nil || p.Nombre != nombreDePrueba {
		t.Fatalf("%+v", p)
	}
	// El auxiliar lo pone (aquí, a mano: el doble no toca ficheros).
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), nuevo, 0o644)
	_ = fijarEnv(filepath.Join(dir, ".env"), VariableNombrePublico, nombreDePrueba)
	if err := n.Aplicar(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Sin cambios: se pregunta cada 2 minutos, sin pedir nada.
	for range 5 {
		reloj = reloj.Add(2 * time.Minute)
		_ = n.Preparar(context.Background())
	}
	if c.gets != 7 || len(c.posts) != 1 || n.Pendiente() != nil {
		t.Fatalf("%d GETs, %d POSTs", c.gets, len(c.posts))
	}
	// Se apaga: a los 2 minutos queda listo quitarlo.
	c.mu.Lock()
	c.activo = false
	c.mu.Unlock()
	reloj = reloj.Add(2 * time.Minute)
	if err := n.Preparar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := n.Pendiente(); p == nil || p.Nombre != "" {
		t.Fatalf("turned off: removed at once, %+v", p)
	}
}

// Sin cambios en la consola, el certificado se mira cada 12 h: si entra en los
// últimos 30 días, se renueva en esa vuelta, no antes.
func TestNombrePublicoRenuevaCada12Horas(t *testing.T) {
	dir, clave := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	ahora := time.Now()
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-60*24*time.Hour), ahora.Add(30*24*time.Hour+6*time.Hour)), 0o644)
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
		return 200, map[string]string{"nombre": nombreDePrueba, "certificado": string(nuevo)}
	}}
	reloj := ahora
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
	n.Ahora = func() time.Time { return reloj }
	if err := n.Preparar(context.Background()); err != nil || n.Pendiente() != nil {
		t.Fatal("more than 30 days left: nothing")
	}
	reloj = reloj.Add(7 * time.Hour) // ya en los 30 días, pero aún no toca mirarlo
	_ = n.Preparar(context.Background())
	if len(c.posts) != 0 {
		t.Fatal("not before 12 h")
	}
	reloj = reloj.Add(5 * time.Hour)
	if err := n.Preparar(context.Background()); err != nil || len(c.posts) != 1 || n.Pendiente() == nil {
		t.Fatalf("renewed at 12 h: %v, %d POSTs", err, len(c.posts))
	}
}

// 409 (el panel aún no conoce el registro, o el nombre aún no está pedido) es
// una espera normal de una hora, no un fallo ni una consola anterior.
func TestNombrePublicoPanelAunNoListo(t *testing.T) {
	for _, resultado := range []string{"registro-desconocido", "sin-nombre"} {
		dir, _ := nodoPublico(t, "")
		c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
			return 409, map[string]any{"resultado": resultado}
		}}
		reloj := time.Now()
		var registro []string
		n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
		n.Ahora = func() time.Time { return reloj }
		n.Log = func(m string, _ ...any) { registro = append(registro, m) }
		if err := n.Preparar(context.Background()); err != nil {
			t.Fatalf("%s: not a failure: %v", resultado, err)
		}
		if len(registro) == 0 || !strings.Contains(registro[len(registro)-1], resultado) || strings.Contains(registro[len(registro)-1], "does not issue") {
			t.Fatalf("%s: %v", resultado, registro)
		}
		reloj = reloj.Add(30 * time.Minute)
		_ = n.Preparar(context.Background())
		if len(c.posts) != 1 {
			t.Fatalf("%s: not before an hour", resultado)
		}
		reloj = reloj.Add(31 * time.Minute)
		_ = n.Preparar(context.Background())
		if len(c.posts) != 2 {
			t.Fatalf("%s: again after an hour", resultado)
		}
	}
}

func TestNombrePublicoRechazaUnCertificadoMalo(t *testing.T) {
	ahora := time.Now()
	otra, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	casos := map[string]func(clave *ecdsa.PrivateKey) string{
		"for": func(k *ecdsa.PrivateKey) string {
			return string(certificadoPublico(t, "otro.nodos.seguridadsi.com", k, ahora, ahora.Add(time.Hour)))
		},
		"node key": func(*ecdsa.PrivateKey) string {
			return string(certificadoPublico(t, nombreDePrueba, otra, ahora, ahora.Add(time.Hour)))
		},
		"valid now": func(k *ecdsa.PrivateKey) string {
			return string(certificadoPublico(t, nombreDePrueba, k, ahora.Add(-48*time.Hour), ahora.Add(-time.Hour)))
		},
		"chain": func(k *ecdsa.PrivateKey) string {
			b, _ := pem.Decode(certificadoPublico(t, nombreDePrueba, k, ahora, ahora.Add(time.Hour)))
			return string(pem.EncodeToMemory(b))
		},
		"PRIVATE KEY": func(k *ecdsa.PrivateKey) string {
			der, _ := x509.MarshalECPrivateKey(k)
			return string(certificadoPublico(t, nombreDePrueba, k, ahora, ahora.Add(time.Hour))) + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
		},
	}
	for motivo, cert := range casos {
		dir, clave := nodoPublico(t, "")
		c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
			return 200, map[string]string{"nombre": nombreDePrueba, "certificado": cert(clave)}
		}}
		n := nombrePublicoDePrueba(c.servidor(t), dir, func(context.Context, PedidoPublico) ResultadoCA {
			t.Fatal("a bad certificate never gets to the helper")
			return ResultadoCA{}
		})
		err := n.Preparar(context.Background())
		if err == nil || !strings.Contains(err.Error(), motivo) || n.Pendiente() != nil {
			t.Errorf("%s: %v", motivo, err)
		}
		_ = n.Aplicar(context.Background())
	}
}

func TestNombrePublicoNombreRaroDeLaConsola(t *testing.T) {
	dir, _ := nodoPublico(t, "")
	c := &consolaPublica{activo: true, nombre: "x.nodos.seguridadsi.com {\n}\n", contestar: func(int, *x509.CertificateRequest) (int, any) {
		t.Fatal("nothing is asked for an invalid name")
		return 500, nil
	}}
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
	if err := n.Preparar(context.Background()); err == nil || n.Pendiente() != nil {
		t.Fatal("an invalid name must stop here")
	}
}

func TestNombrePublicoSeApaga(t *testing.T) {
	dir, _ := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	c := &consolaPublica{activo: false}
	var lanzado *PedidoPublico
	n := nombrePublicoDePrueba(c.servidor(t), dir, func(_ context.Context, p PedidoPublico) ResultadoCA {
		lanzado = &p
		return ResultadoCA{Estado: CAAplicada}
	})
	if err := n.Preparar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := n.Aplicar(context.Background()); err != nil || lanzado == nil || lanzado.Nombre != "" {
		t.Fatalf("%v %+v", err, lanzado)
	}
	// Apagado y sin la variable: nada que hacer.
	dir, _ = nodoPublico(t, "")
	n = nombrePublicoDePrueba(c.servidor(t), dir, nil)
	if err := n.Preparar(context.Background()); err != nil || n.Pendiente() != nil {
		t.Fatal("nothing to remove")
	}
}

func TestNombrePublicoCuentaElFalloEnElSiguientePedido(t *testing.T) {
	dir, clave := nodoPublico(t, "")
	ahora := time.Now()
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
		return 200, map[string]string{"nombre": nombreDePrueba, "certificado": string(nuevo)}
	}}
	reloj := ahora
	n := nombrePublicoDePrueba(c.servidor(t), dir, func(context.Context, PedidoPublico) ResultadoCA {
		return ResultadoCA{Estado: CAFallida, Detalle: "the console did not answer with the new certificate"}
	})
	n.Ahora = func() time.Time { return reloj }
	_ = n.Preparar(context.Background())
	if err := n.Aplicar(context.Background()); err == nil || n.Pendiente() != nil {
		t.Fatal("the failure is returned")
	}
	// Antes de una hora no se repite; pasada la hora, sí, y lo cuenta.
	reloj = reloj.Add(30 * time.Minute)
	_ = n.Preparar(context.Background())
	if len(c.posts) != 1 {
		t.Fatal("not before an hour")
	}
	reloj = reloj.Add(31 * time.Minute)
	_ = n.Preparar(context.Background())
	if len(c.posts) != 2 || !strings.Contains(c.posts[1]["error"], "did not answer") || c.posts[0]["error"] != "" {
		t.Fatalf("%v", c.posts)
	}
}

func TestNombrePublicoConsolaAnterior(t *testing.T) {
	dir, _ := nodoPublico(t, "")
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	n := nombrePublicoDePrueba(srv, dir, nil)
	if err := n.Preparar(context.Background()); err != nil || n.Pendiente() != nil {
		t.Fatal("a console without the route: nothing")
	}
}

func TestNombrePublicoCupo(t *testing.T) {
	dir, _ := nodoPublico(t, "")
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(int, *x509.CertificateRequest) (int, any) {
		return 429, map[string]any{"resultado": "cupo", "reintentar": 3 * 24 * 3600}
	}}
	reloj := time.Now()
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
	n.Ahora = func() time.Time { return reloj }
	if err := n.Preparar(context.Background()); err == nil {
		t.Fatal("quota")
	}
	reloj = reloj.Add(2 * 24 * time.Hour)
	_ = n.Preparar(context.Background())
	if len(c.posts) != 1 {
		t.Fatal("it waits what the panel says")
	}
}

// cambioPublicoDePrueba: el auxiliar con compose y Docker falsos.
func cambioPublicoDePrueba(t *testing.T, dir, nombre string, cert []byte, comprobar func(context.Context, string, *x509.Certificate, []*x509.Certificate) error) *CambioPublico {
	return &CambioPublico{Dir: dir, Proyecto: "sugardaddy", Nombre: nombre, Certificado: cert,
		Docker: docker.Nuevo(dockerFalso(t, dir)), Binario: composeFalso(t, dir), Comprobar: comprobar, Pausa: time.Millisecond}
}

func TestCambioPublico(t *testing.T) {
	dir, clave := nodoPublico(t, "")
	ahora := time.Now()
	cert := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	comprobado := false
	c := cambioPublicoDePrueba(t, dir, nombreDePrueba, cert, func(_ context.Context, nombre string, hoja *x509.Certificate, cadena []*x509.Certificate) error {
		env, _ := LeerEnv(filepath.Join(dir, ".env"))
		if env[VariableNombrePublico] != nombreDePrueba || !strings.Contains(llamadas(t, dir), "up -d --no-deps --force-recreate --pull never https") {
			t.Fatal("it must check after recreating https with the name in .env")
		}
		if nombre != nombreDePrueba || hoja.DNSNames[0] != nombreDePrueba || len(cadena) != 1 {
			t.Fatalf("checking %s", nombre)
		}
		comprobado = true
		return nil
	})
	r := c.Aplicar(context.Background())
	if r.Estado != CAAplicada || !comprobado || !strings.Contains(r.Detalle, "https://"+nombreDePrueba) {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroCertificadoPublico)); string(b) != string(cert) {
		t.Fatal("certs/publico.pem must hold the new certificate")
	}
	if env, _ := LeerEnv(filepath.Join(dir, ".env")); env["POSTGRES_PASSWORD"] != "no-tocar" || env["CONSOLA_DOMINIO"] != "consola.aldanza.local" {
		t.Fatalf("the rest of .env stays: %v", env)
	}
	// La segunda vez, con lo mismo, no se recrea nada.
	antes := strings.Count(llamadas(t, dir), "--force-recreate")
	if r := c.Aplicar(context.Background()); r.Estado != CAAplicada || strings.Count(llamadas(t, dir), "--force-recreate") != antes {
		t.Fatalf("%+v", r)
	}
}

func TestCambioPublicoVuelveAlAnterior(t *testing.T) {
	dir, clave := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	ahora := time.Now()
	viejo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-60*24*time.Hour), ahora.Add(20*24*time.Hour))
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), viejo, 0o644)
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := cambioPublicoDePrueba(t, dir, nombreDePrueba, nuevo, func(context.Context, string, *x509.Certificate, []*x509.Certificate) error {
		return errors.New("the console presents another certificate")
	})
	r := c.Aplicar(context.Background())
	if r.Estado != CAFallida || !strings.Contains(r.Detalle, "presents another certificate") || !strings.Contains(r.Detalle, "previous certificate") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroCertificadoPublico)); string(b) != string(viejo) {
		t.Fatal("the previous certificate must be back")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroCertificadoPublicoAnterior)); string(b) != string(viejo) {
		t.Fatal("the previous certificate is kept aside")
	}
	if env, _ := LeerEnv(filepath.Join(dir, ".env")); env[VariableNombrePublico] != nombreDePrueba {
		t.Fatal("the name stays with the previous certificate")
	}
	if strings.Count(llamadas(t, dir), "--force-recreate") != 2 {
		t.Fatalf("https must be recreated again:\n%s", llamadas(t, dir))
	}
}

func TestCambioPublicoVuelveSinNadaAntes(t *testing.T) {
	dir, clave := nodoPublico(t, "")
	_ = os.WriteFile(filepath.Join(dir, "CAE"), nil, 0o600) // https se reinicia en bucle
	ahora := time.Now()
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := cambioPublicoDePrueba(t, dir, nombreDePrueba, nuevo, func(context.Context, string, *x509.Certificate, []*x509.Certificate) error {
		t.Fatal("it must not get to check")
		return nil
	})
	r := c.Aplicar(context.Background())
	if r.Estado != CAFallida || !strings.Contains(r.Detalle, "does not stay up") || !strings.Contains(r.Detalle, "usual address only") {
		t.Fatalf("%+v", r)
	}
	if existe(filepath.Join(dir, FicheroCertificadoPublico)) {
		t.Fatal("the new certificate must be gone")
	}
	if env, _ := LeerEnv(filepath.Join(dir, ".env")); env[VariableNombrePublico] != "" || env["POSTGRES_PASSWORD"] != "no-tocar" {
		t.Fatalf(".env must be back as it was: %v", env)
	}
}

// Una clave nueva (la vieja se perdió): el certificado de antes ya no casa, y con
// él Caddy no arrancaría. No se vuelve a él: el nombre público se quita.
func TestCambioPublicoNoVuelveAUnoQueNoCasa(t *testing.T) {
	dir, _ := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	otra, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ahora := time.Now()
	viejo := certificadoPublico(t, nombreDePrueba, otra, ahora.Add(-time.Hour), ahora.Add(20*24*time.Hour))
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), viejo, 0o644)
	clave, _ := LeerClavePublico(filepath.Join(dir, FicheroClavePublico))
	nuevo := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := cambioPublicoDePrueba(t, dir, nombreDePrueba, nuevo, func(context.Context, string, *x509.Certificate, []*x509.Certificate) error {
		return errors.New("timeout")
	})
	if r := c.Aplicar(context.Background()); r.Estado != CAFallida || !strings.Contains(r.Detalle, "usual address only") {
		t.Fatalf("%+v", r)
	}
	if env, _ := LeerEnv(filepath.Join(dir, ".env")); env[VariableNombrePublico] != "" {
		t.Fatal("the name must be removed")
	}
}

func TestCambioPublicoRechazaUnCertificadoMalo(t *testing.T) {
	dir, _ := nodoPublico(t, "")
	otra, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ahora := time.Now()
	malo := certificadoPublico(t, nombreDePrueba, otra, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := cambioPublicoDePrueba(t, dir, nombreDePrueba, malo, nil)
	if r := c.Aplicar(context.Background()); r.Estado != CAFallida || !strings.Contains(r.Detalle, "node key") {
		t.Fatalf("%+v", r)
	}
	if existe(filepath.Join(dir, FicheroCertificadoPublico)) || llamadas(t, dir) != "" {
		t.Fatal("nothing must change")
	}
	c = cambioPublicoDePrueba(t, dir, "x.nodos.seguridadsi.com {\n}", malo, nil)
	if r := c.Aplicar(context.Background()); r.Estado != CAFallida || llamadas(t, dir) != "" {
		t.Fatalf("%+v", r)
	}
}

func TestCambioPublicoQuitar(t *testing.T) {
	dir, _ := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	c := cambioPublicoDePrueba(t, dir, "", nil, nil)
	if r := c.Aplicar(context.Background()); r.Estado != CAAplicada || !strings.Contains(r.Detalle, "removed") {
		t.Fatalf("%+v", r)
	}
	if env, _ := LeerEnv(filepath.Join(dir, ".env")); env[VariableNombrePublico] != "" || env["POSTGRES_PASSWORD"] != "no-tocar" {
		t.Fatalf("%v", env)
	}
	if strings.Count(llamadas(t, dir), "--force-recreate") != 1 {
		t.Fatal("https must be recreated")
	}
	// Si https no aguanta sin él, vuelve como estaba.
	dir, _ = nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	_ = os.WriteFile(filepath.Join(dir, "CAE"), nil, 0o600)
	c = cambioPublicoDePrueba(t, dir, "", nil, nil)
	if r := c.Aplicar(context.Background()); r.Estado != CAFallida {
		t.Fatalf("%+v", r)
	}
	if env, _ := LeerEnv(filepath.Join(dir, ".env")); env[VariableNombrePublico] != nombreDePrueba {
		t.Fatal(".env must be back as it was")
	}
}

func TestProbarCertificadoPublico(t *testing.T) {
	clave, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ahora := time.Now()
	pemCert := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(time.Hour))
	hoja, cadena, err := ValidarCertificadoPublico(pemCert, nombreDePrueba, clave, ahora)
	if err != nil {
		t.Fatal(err)
	}
	otro := certificadoPublico(t, nombreDePrueba, clave, ahora.Add(-time.Minute), ahora.Add(time.Hour))
	servir := func(certPEM []byte) string {
		der, _ := x509.MarshalECPrivateKey(clave)
		par, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
		if err != nil {
			t.Fatal(err)
		}
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{par}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					_ = c.(*tls.Conn).Handshake()
					_, _ = io.Copy(io.Discard, c)
					c.Close()
				}(c)
			}
		}()
		return l.Addr().String()
	}
	if err := ProbarCertificadoPublico(context.Background(), servir(pemCert), nombreDePrueba, hoja, cadena); err != nil {
		t.Fatalf("the same certificate: %v", err)
	}
	if err := ProbarCertificadoPublico(context.Background(), servir(otro), nombreDePrueba, hoja, cadena); err == nil {
		t.Fatal("another certificate must fail")
	}
}

func TestNombrePublicoConsolaQueNoContesta(t *testing.T) {
	dir, _ := nodoPublico(t, "")
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	reloj := time.Now()
	n := nombrePublicoDePrueba(srv, dir, nil)
	n.Ahora = func() time.Time { return reloj }
	if err := n.Preparar(context.Background()); err == nil {
		t.Fatal("the console does not answer")
	}
	n.mu.Lock()
	consulta := n.consulta
	n.mu.Unlock()
	if consulta.Sub(reloj) != time.Minute {
		t.Fatalf("while the node starts, asked again in a minute, not %v", consulta.Sub(reloj))
	}
}

// Una clave nueva (la de publico.key se perdió o no sirve) no toca publico.key:
// va a publico.key.nuevo, y Caddy sigue con el par de antes hasta que el
// auxiliar cambia los dos.
func TestNombrePublicoClaveNuevaNoTocaLaDeCaddy(t *testing.T) {
	dir, vieja := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	ahora := time.Now()
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), certificadoPublico(t, nombreDePrueba, vieja, ahora.Add(-time.Hour), ahora.Add(60*24*time.Hour)), 0o644)
	_ = os.WriteFile(filepath.Join(dir, FicheroClavePublico), []byte("rota"), 0o600)
	var csrClave *ecdsa.PublicKey
	c := &consolaPublica{activo: true, nombre: nombreDePrueba, contestar: func(_ int, csr *x509.CertificateRequest) (int, any) {
		csrClave, _ = csr.PublicKey.(*ecdsa.PublicKey)
		return 202, map[string]any{"estado": "emitiendo", "reintentar": 600}
	}}
	n := nombrePublicoDePrueba(c.servidor(t), dir, nil)
	n.Pausa = time.Microsecond
	_ = n.Preparar(context.Background())
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroClavePublico)); string(b) != "rota" {
		t.Fatal("publico.key must not change before its certificate is there")
	}
	nueva, err := LeerClavePublico(filepath.Join(dir, FicheroClavePublicoNueva))
	if err != nil || csrClave == nil || !csrClave.Equal(&nueva.PublicKey) {
		t.Fatalf("the CSR must carry the new key in publico.key.nuevo: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, FicheroClavePublicoNueva)); fi.Mode().Perm() != 0o600 {
		t.Fatal("the new key must be 0600")
	}
	// La siguiente vez reutiliza esa misma (el panel devuelve el mismo certificado).
	k, esNueva, creada, err := ClavePublico(dir)
	if err != nil || !esNueva || creada || !k.Equal(nueva) {
		t.Fatalf("%v %v %v", esNueva, creada, err)
	}
}

func TestCambioPublicoPasaLaClaveNuevaConSuCertificado(t *testing.T) {
	dir, vieja := nodoPublico(t, "NOMBRE_PUBLICO="+nombreDePrueba+"\n")
	ahora := time.Now()
	viejoPem := certificadoPublico(t, nombreDePrueba, vieja, ahora.Add(-time.Hour), ahora.Add(20*24*time.Hour))
	_ = os.WriteFile(filepath.Join(dir, FicheroCertificadoPublico), viejoPem, 0o644)
	viejaBytes, _ := os.ReadFile(filepath.Join(dir, FicheroClavePublico))
	nueva, _, _ := AsegurarClavePublico(filepath.Join(dir, FicheroClavePublicoNueva))
	nuevaBytes, _ := os.ReadFile(filepath.Join(dir, FicheroClavePublicoNueva))
	cert := certificadoPublico(t, nombreDePrueba, nueva, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))

	// Sale mal: vuelven la clave, el certificado y el nombre de antes; la nueva, a .nuevo.
	c := cambioPublicoDePrueba(t, dir, nombreDePrueba, cert, func(context.Context, string, *x509.Certificate, []*x509.Certificate) error {
		if b, _ := os.ReadFile(filepath.Join(dir, FicheroClavePublico)); string(b) != string(nuevaBytes) {
			t.Error("https must be recreated with the new key in publico.key")
		}
		if existe(filepath.Join(dir, FicheroClavePublicoNueva)) {
			t.Error("publico.key.nuevo must have moved")
		}
		return errors.New("the console presents another certificate")
	})
	if r := c.Aplicar(context.Background()); r.Estado != CAFallida || !strings.Contains(r.Detalle, "previous certificate") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroClavePublico)); string(b) != string(viejaBytes) {
		t.Fatal("the previous key must be back")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroClavePublicoNueva)); string(b) != string(nuevaBytes) {
		t.Fatal("the new key goes back to publico.key.nuevo")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroCertificadoPublico)); string(b) != string(viejoPem) {
		t.Fatal("the previous certificate must be back")
	}
	if env, _ := LeerEnv(filepath.Join(dir, ".env")); env[VariableNombrePublico] != nombreDePrueba {
		t.Fatal("the previous pair matches: the name stays")
	}

	// Sale bien: publico.key es la nueva, publico.pem el nuevo, y no queda .nuevo.
	c = cambioPublicoDePrueba(t, dir, nombreDePrueba, cert, func(context.Context, string, *x509.Certificate, []*x509.Certificate) error { return nil })
	if r := c.Aplicar(context.Background()); r.Estado != CAAplicada {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroClavePublico)); string(b) != string(nuevaBytes) {
		t.Fatal("publico.key must be the new key")
	}
	if fi, _ := os.Stat(filepath.Join(dir, FicheroClavePublico)); fi.Mode().Perm() != 0o600 {
		t.Fatal("the key stays 0600")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, FicheroCertificadoPublico)); string(b) != string(cert) || existe(filepath.Join(dir, FicheroClavePublicoNueva)) {
		t.Fatal("publico.pem must be the new certificate, and no publico.key.nuevo left")
	}
}

// Sin publico.key de antes (nunca la hubo): si sale mal, no queda ninguna en
// publico.key y la nueva vuelve a .nuevo.
func TestCambioPublicoClaveNuevaSinNadaAntes(t *testing.T) {
	dir, _ := nodoPublico(t, "")
	_ = os.Remove(filepath.Join(dir, FicheroClavePublico))
	nueva, _, _ := AsegurarClavePublico(filepath.Join(dir, FicheroClavePublicoNueva))
	ahora := time.Now()
	cert := certificadoPublico(t, nombreDePrueba, nueva, ahora.Add(-time.Minute), ahora.Add(90*24*time.Hour))
	c := cambioPublicoDePrueba(t, dir, nombreDePrueba, cert, func(context.Context, string, *x509.Certificate, []*x509.Certificate) error {
		return errors.New("timeout")
	})
	if r := c.Aplicar(context.Background()); r.Estado != CAFallida || !strings.Contains(r.Detalle, "usual address only") {
		t.Fatalf("%+v", r)
	}
	if existe(filepath.Join(dir, FicheroClavePublico)) || existe(filepath.Join(dir, FicheroCertificadoPublico)) || !existe(filepath.Join(dir, FicheroClavePublicoNueva)) {
		t.Fatal("back to nothing, with the new key kept aside")
	}
}

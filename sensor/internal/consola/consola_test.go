// SPDX-License-Identifier: AGPL-3.0-only

package consola

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

// SubirArtefacto manda los metadatos en la query y el binario en el cuerpo,
// autenticado con el token; mapea el estado de la consola a sus errores.
func TestSubirArtefacto(t *testing.T) {
	var gotPath, gotAuth, gotTipo, gotCuerpo string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		gotTipo = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotCuerpo = string(b)
		switch r.URL.Query().Get("sha256") {
		case "ok":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "nuevo":
			w.WriteHeader(http.StatusNotFound)
		case "grande":
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		case "apagado":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	c := Nuevo(srv.URL, "tok")
	ctx := context.Background()

	if err := c.SubirArtefacto(ctx, "ev-1", "descarga", "ok", "virus.sh", []byte("hola")); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok" || gotTipo != "application/octet-stream" || gotCuerpo != "hola" {
		t.Fatalf("petición mal armada: auth=%q tipo=%q cuerpo=%q", gotAuth, gotTipo, gotCuerpo)
	}
	for _, trozo := range []string{"evento=ev-1", "tipo=descarga", "sha256=ok", "nombre=virus.sh"} {
		if !strings.Contains(gotPath, trozo) {
			t.Fatalf("la query no lleva %q: %q", trozo, gotPath)
		}
	}
	// 404: el evento aún no llegó a la consola → transitorio, se reintenta.
	if err := c.SubirArtefacto(ctx, "ev", "descarga", "nuevo", "", nil); !errors.Is(err, ErrEventoNoVisto) {
		t.Fatalf("un 404 tenía que ser ErrEventoNoVisto: %v", err)
	}
	// 413 y 403: rechazo definitivo, no se reintenta.
	for _, sha := range []string{"grande", "apagado"} {
		if err := c.SubirArtefacto(ctx, "ev", "descarga", sha, "", nil); !errors.Is(err, ErrArtefactoRechazado) {
			t.Fatalf("%s tenía que ser ErrArtefactoRechazado: %v", sha, err)
		}
	}
	// Sin nombre: el parámetro no va.
	_ = c.SubirArtefacto(ctx, "ev", "escritura", "ok", "", []byte("x"))
	if strings.Contains(gotPath, "nombre=") {
		t.Fatalf("sin nombre no debía ir el parámetro: %q", gotPath)
	}
}

// El plan trae los toques pedidos, y cómo fue cada uno se cuenta con el token.
func TestToques(t *testing.T) {
	var gotAuth, gotRuta, gotCuerpo string
	estado := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"sensor":"s1","trampas":[],"toques":[{"id":"t1","trampa":"ftp","direccion":"10.0.0.11","puerto":21,"codigo":"abc12345","ips":["172.20.0.1"]}]}`))
			return
		}
		gotAuth, gotRuta = r.Header.Get("Authorization"), r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotCuerpo = string(b)
		w.WriteHeader(estado)
	}))
	defer srv.Close()
	c := Nuevo(srv.URL, "tok")
	ctx := context.Background()

	p, err := c.Plan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Toques) != 1 || p.Toques[0].Puerto != 21 || p.Toques[0].Codigo != "abc12345" || p.Toques[0].IPs[0] != "172.20.0.1" {
		t.Fatalf("toques = %+v", p.Toques)
	}

	if err := c.InformarToque(ctx, "t1", false, "connection refused"); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok" || gotRuta != "/api/sensor/toques" {
		t.Fatalf("auth %q, ruta %q", gotAuth, gotRuta)
	}
	if !strings.Contains(gotCuerpo, `"ok":false`) || !strings.Contains(gotCuerpo, "connection refused") {
		t.Fatalf("cuerpo = %s", gotCuerpo)
	}

	estado = http.StatusInternalServerError
	if err := c.InformarToque(ctx, "t1", true, ""); err == nil {
		t.Fatal("un 500 tiene que ser un error")
	}
}

// El plan lleva su huella: si la consola contesta que no ha cambiado (304), el
// sensor usa el que ya tiene; si cambia, lo baja de nuevo; y con una consola
// anterior, que no manda ETag, lo baja siempre.
func TestPlanSinCambiosNoSeVuelveABajar(t *testing.T) {
	cuerpo := `{"sensor":"s1","ultimoHash":"h1","trampas":[{"id":"t1"}]}`
	etag := `"v1"`
	var enviados, sinCuerpo int
	var conEtag bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if conEtag {
			w.Header().Set("ETag", etag)
			if r.Header.Get("If-None-Match") == etag {
				sinCuerpo++
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
		enviados++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(cuerpo))
	}))
	defer srv.Close()
	c := Nuevo(srv.URL, "token")
	pedir := func() string {
		t.Helper()
		p, err := c.Plan(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Trampas) != 1 {
			t.Fatalf("plan sin sus trampas: %+v", p)
		}
		return p.Trampas[0].ID
	}

	// Consola anterior: sin ETag, cada petición trae el plan entero.
	pedir()
	pedir()
	if enviados != 2 || sinCuerpo != 0 {
		t.Fatalf("sin ETag: enviados=%d sinCuerpo=%d", enviados, sinCuerpo)
	}

	// Con ETag: la primera lo baja, las siguientes reciben 304 y sirve el guardado.
	conEtag = true
	if pedir() != "t1" || pedir() != "t1" || pedir() != "t1" {
		t.Fatal("el plan guardado no es el mismo")
	}
	if enviados != 3 || sinCuerpo != 2 {
		t.Fatalf("con ETag: enviados=%d sinCuerpo=%d", enviados, sinCuerpo)
	}

	// Cambia el plan: huella nueva, se baja otra vez.
	cuerpo, etag = `{"sensor":"s1","ultimoHash":"h2","trampas":[{"id":"t2"}]}`, `"v2"`
	if pedir() != "t2" {
		t.Fatal("no bajó el plan nuevo")
	}
	if enviados != 4 {
		t.Fatalf("tras el cambio: enviados=%d", enviados)
	}
}

// C01: un 500 al entregar es ErrFalloConsola (puede ser una línea que la
// consola no sabe guardar); 502, 503 y 504 son la consola que no está.
func TestEntregarDistingueElFalloDeLaConsola(t *testing.T) {
	for codigo, fallo := range map[int]bool{500: true, 501: true, 502: false, 503: false, 504: false, 401: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "x", codigo)
		}))
		_, err := Nuevo(srv.URL, "t").Entregar(context.Background(), [][]byte{[]byte("{}")})
		srv.Close()
		if err == nil || errors.Is(err, ErrFalloConsola) != fallo {
			t.Errorf("%d: err %v, ErrFalloConsola esperado %v", codigo, err, fallo)
		}
	}
}

// §4.11 (auditoría 2026-11-23): las aceptadas fuera de [0, len(lineas)] son una
// respuesta rota (error normal, sin pánico ni ErrFalloConsola); dentro, valen.
func TestEntregarRechazaAceptadasImposibles(t *testing.T) {
	lineas := [][]byte{[]byte("{}"), []byte("{}"), []byte("{}")}
	for aceptadas, vale := range map[int]bool{-1: false, 0: true, 3: true, 4: false, 999999: false, -1 << 40: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"ok":true,"aceptadas":%d}`, aceptadas)
		}))
		r, err := Nuevo(srv.URL, "t").Entregar(context.Background(), lineas)
		srv.Close()
		if vale && (err != nil || r.Aceptadas != aceptadas) {
			t.Errorf("%d: err %v, aceptadas %d", aceptadas, err, r.Aceptadas)
		}
		if !vale && (err == nil || errors.Is(err, ErrFalloConsola) || r.Aceptadas != 0) {
			t.Errorf("%d: quería un error normal y nada aceptado; err %v, aceptadas %d", aceptadas, err, r.Aceptadas)
		}
	}
}

// Una consola tomada no puede meter miles de trampas (copias de un manifiesto firmado con ids
// distintos): el plan se rechaza entero, sin truncarlo (truncar haría retirar las que quedan fuera).
func TestPlanConDemasiadasTrampasSeRechaza(t *testing.T) {
	servir := func(n, toques int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var b strings.Builder
			b.WriteString(`{"sensor":"s","trampas":[`)
			for i := 0; i < n; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"id":"t-%d"}`, i)
			}
			b.WriteString(`],"toques":[`)
			for i := 0; i < toques; i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"id":"q-%d"}`, i)
			}
			b.WriteString(`]}`)
			_, _ = w.Write([]byte(b.String()))
		}))
	}
	for _, c := range []struct {
		trampas, toques int
		vale            bool
	}{{TopeTrampasPlan, 0, true}, {TopeTrampasPlan + 1, 0, false}, {1, TopeToquesPlan, true}, {1, TopeToquesPlan + 1, false}} {
		srv := servir(c.trampas, c.toques)
		p, err := Nuevo(srv.URL, "t").Plan(context.Background())
		srv.Close()
		if c.vale && (err != nil || len(p.Trampas) != c.trampas) {
			t.Errorf("%d trampas y %d toques: debía valer; err %v, %d trampas", c.trampas, c.toques, err, len(p.Trampas))
		}
		if !c.vale && (err == nil || len(p.Trampas) != 0) {
			t.Errorf("%d trampas y %d toques: debía rechazarse; err %v, %d trampas", c.trampas, c.toques, err, len(p.Trampas))
		}
	}
}

// Un plan de más del tope de bytes no se lee entero.
func TestPlanMasGrandeQueElTopeSeRechaza(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sensor":"`))
		chunk := []byte(strings.Repeat("a", 1<<20))
		for i := 0; i < topePlan>>20+2; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	if _, err := Nuevo(srv.URL, "t").Plan(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("un plan por encima del tope tenía que rechazarse: %v", err)
	}
}

// El cliente de la consola no sigue una redirección a otra máquina ni de https a http: el token y
// los eventos no van a donde diga una consola suplantada.
func TestClienteNoSigueRedireccionesAOtraMaquina(t *testing.T) {
	var visitas int
	otra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		visitas++
		_, _ = w.Write([]byte(`{"sensor":"robado"}`))
	}))
	defer otra.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otra.URL+"/api/sensor/plan", http.StatusFound)
	}))
	defer srv.Close()
	c := Nuevo(srv.URL, "t")
	if _, err := c.Plan(context.Background()); err == nil {
		t.Fatal("el plan de una máquina a la que redirige la consola no se debe aceptar")
	}
	if _, err := c.Entregar(context.Background(), [][]byte{[]byte("{}")}); err == nil {
		t.Fatal("la entrega redirigida a otra máquina no se debe dar por buena")
	}
	if visitas != 0 {
		t.Fatalf("el cliente llegó a pedir a la otra máquina %d veces", visitas)
	}
}

// Los topes de trampas y toques se aplican ANTES de decodificar: un plan con cientos de miles
// de entradas vacías no puede gastar memoria en decodificarlas para luego contarlas.
func TestPlanConMilesDeTrampasVaciasNoSeDecodifica(t *testing.T) {
	for _, campo := range []string{"trampas", "TRAMPAS", "senuelos", "toques"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"sensor":"s","` + campo + `":[` + strings.Repeat("{},", 300000) + `{}]}`))
		}))
		var antes, despues runtime.MemStats
		runtime.ReadMemStats(&antes)
		_, err := Nuevo(srv.URL, "t").Plan(context.Background())
		runtime.ReadMemStats(&despues)
		srv.Close()
		if err == nil {
			t.Errorf("%s: un plan con 300001 entradas tenía que rechazarse", campo)
		}
		if gastado := despues.TotalAlloc - antes.TotalAlloc; gastado > 24<<20 {
			t.Errorf("%s: se gastaron %d MiB en rechazarlo: se decodificó antes de contar", campo, gastado>>20)
		}
	}
}

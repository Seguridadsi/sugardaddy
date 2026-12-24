// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// servidorVariasIP monta la trampa como servidorPrueba, pero cada conexión
// parece venir de una IP distinta (198.51.100.x según su puerto): así 16
// peticiones a la vez ocupan las 16 plazas de lectura y no solo la cuarta parte
// de una IP.
func servidorVariasIP(t *testing.T) (*servidor, *httptest.Server) {
	t.Helper()
	ruta := t.TempDir() + "/ia.json"
	cfg := conf{
		registro: ruta, version: versiones[0], catalogo: "general",
		maxConex: 256, maxConexIP: 16,
		maxCuerpo: 256 << 10, maxCuerpos: 16, maxBlob: 8 << 20, maxLogDia: 64 << 20,
		resumen: time.Minute, pausa: 0,
	}
	reg, err := nuevoRegistrador(cfg.registro, cfg.maxLogDia, cfg.resumen, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reg.cerrar)
	s := nuevoServidor(cfg, "semilla-de-prueba", reg, time.Now().UTC())
	s.espera = 30 * time.Second // que nadie se quede sin plaza: se mide la memoria, no la cola
	ts := httptest.NewUnstartedServer(s.rutas())
	ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		_, puerto := origen(c.RemoteAddr())
		ip := fmt.Sprintf("198.51.100.%d", 1+puerto%200)
		return context.WithValue(ctx, claveConn, &datosConn{ip: ip, puerto: puerto, session: nuevaSesion()})
	}
	ts.Start()
	t.Cleanup(ts.Close)
	return s, ts
}

// cuerpoRelleno: un cuerpo JSON de casi tam bytes: cabeza, copias de elem
// separadas por comas (p. ej. 87.000 objetos vacíos en "tools") y cola.
func cuerpoRelleno(cabeza, elem, cola string, tam int) string {
	var b strings.Builder
	b.WriteString(cabeza)
	for primero := true; b.Len()+len(elem)+1+len(cola) <= tam; primero = false {
		if !primero {
			b.WriteByte(',')
		}
		b.WriteString(elem)
	}
	b.WriteString(cola)
	return b.String()
}

// TestMemoriaCuerposQueSeMultiplican: cuerpos de 255 KB llenos de objetos o
// listas vacías (que, decodificados en any, ocupan 20 veces lo que pesan),
// 16 a la vez y varias rondas, no disparan la memoria: es lo que tumbaba por
// OOM la trampa del banco (64 MB). Mide el montón en uso con los mismos topes
// del contenedor (GOMEMLIMIT 48 MiB, GOGC 50).
func TestMemoriaCuerposQueSeMultiplican(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(48 << 20))
	defer debug.SetGCPercent(debug.SetGCPercent(50))
	// Como en el contenedor (0,25 de CPU: Go usa 2 hilos). Además, con decenas
	// de hilos cada uno retiene sus propios trozos del montón y la medida
	// dependería de la máquina que construye la imagen.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	s, ts := servidorVariasIP(t)
	modelo := unModelo(t, s)
	const tam = 255 << 10
	m := `{"model":"` + modelo + `","stream":false,`
	casos := []struct{ ruta, cuerpo string }{
		{"/api/chat", cuerpoRelleno(m+`"tools":[`, `{}`, `]}`, tam)},
		{"/api/chat", cuerpoRelleno(m+`"messages":[`, `{}`, `]}`, tam)},
		{"/api/chat", cuerpoRelleno(m+`"messages":[{"role":"user","content":[`, `{}`, `]}]}`, tam)},
		{"/api/generate", cuerpoRelleno(m+`"tools":[`, `[]`, `]}`, tam)},
		{"/api/embed", cuerpoRelleno(m+`"input":[`, `""`, `]}`, tam)},
		{"/api/embed", cuerpoRelleno(m+`"input":[`, `{}`, `]}`, tam)},
		{"/v1/chat/completions", cuerpoRelleno(m+`"tools":[`, `{}`, `]}`, tam)},
		{"/v1/completions", cuerpoRelleno(m+`"prompt":[`, `"a"`, `]}`, tam)},
		{"/v1/embeddings", cuerpoRelleno(m+`"input":[`, `{}`, `]}`, tam)},
		{"/api/create", cuerpoRelleno(`{"model":"x","files":{`, `"":{}`, `}}`, tam)},
		{"/api/create", cuerpoRelleno(`{"model":"x","adapters":{`, `"":""`, `}}`, tam)},
	}
	for _, c := range casos {
		if len(c.cuerpo) > tam || len(c.cuerpo) < tam-64 {
			t.Fatalf("cuerpo de prueba mal hecho: %d bytes", len(c.cuerpo))
		}
	}

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var pico atomic.Uint64
	parar := make(chan struct{})
	var muestreo sync.WaitGroup
	muestreo.Add(1)
	go func() {
		defer muestreo.Done()
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > pico.Load() {
				pico.Store(ms.HeapInuse)
			}
			select {
			case <-parar:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()

	cliente := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 0, MaxIdleConnsPerHost: 32}}
	var codigos sync.Map
	for _, c := range casos {
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				metodo := http.MethodPost
				req, _ := http.NewRequest(metodo, ts.URL+c.ruta, strings.NewReader(c.cuerpo))
				resp, err := cliente.Do(req)
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				codigos.Store(c.ruta+" "+fmt.Sprint(resp.StatusCode), true)
			}()
		}
		wg.Wait()
	}
	close(parar)
	muestreo.Wait()

	crecio := int64(pico.Load()) - int64(base.HeapInuse)
	t.Logf("montón en uso: base %d KB, pico %d KB (+%d KB)", base.HeapInuse>>10, pico.Load()>>10, crecio>>10)
	codigos.Range(func(k, _ any) bool { t.Log("respuesta:", k); return true })
	// 16 cuerpos de 256 KB leídos a la vez son 4 MB; con su copia en bruto, lo
	// que se extrae de ellos y lo que el recolector aún no ha barrido, unas
	// pocas veces eso (con la decodificación en any pasaba de 80 MB). Lo que no
	// puede es acercarse a los 64 MB del contenedor.
	if crecio > 24<<20 {
		t.Fatalf("el montón crece %d MB con 16 cuerpos a la vez", crecio>>20)
	}
	if n := len(s.cuerpos); n != 0 {
		t.Fatalf("quedan %d plazas sin soltar", n)
	}
}

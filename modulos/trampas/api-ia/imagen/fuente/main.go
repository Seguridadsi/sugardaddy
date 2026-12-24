// SPDX-License-Identifier: AGPL-3.0-only

// Trampa de API de IA expuesta de Sugardaddy (H77). Código propio de
// SeguridadSI, sin dependencias (solo la biblioteca estándar de Go), escrito
// desde la documentación pública de la API de Ollama y de la API compatible
// con OpenAI. Finge un servidor de IA abierto: responde creíble a /api/tags,
// /api/ps, /api/version, /api/generate, /api/chat, /api/pull y a /v1/models y
// /v1/chat/completions, pero NO carga ningún modelo, nunca reenvía a un LLM de
// verdad y nunca abre una conexión hacia fuera.
//
// Registra lo que importa de una API de IA expuesta: quién la descubre, los
// prompts que manda (recortados, con su tamaño y su huella), las claves Bearer
// o x-api-key que prueba (completas, decisión de Kino) y los intentos de
// pull/push/create/delete de modelos (la vía de los CVE de Ollama). Detecta
// LLMjacking (uso del modelo sin autorización) y robo de claves.
//
// Cada trampa parece un servidor distinto y coherente consigo mismo: qué
// modelos tiene, con qué digests, tamaños y fechas, y si tiene GPU, salen de
// una semilla propia (ver identidad.go), no de valores fijos comunes a toda la
// flota.
//
// Ni un atacante puede cegar la trampa para los demás ni tumbarla: cupo de
// conexiones por IP y global, plazos de lectura y escritura, tope del cuerpo
// de cada petición y un registro que reparte su tope diario en bolsas
// (general, prompts, grave, claves, grave compacto y avisos) dejando pasar
// siempre los primeros de cada tipo de cada IP (ver registro.go).
//
// El registro es un fichero JSON por líneas de nombre fijo (ia.json) que no
// crece sin tope: rota una vez al día por renombrado (ia.json.AAAA_MM_DD, que
// el sensor sigue) y tiene un tope de bytes por día.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// contadorConex: conexiones a la vez, global y por IP. Un solo atacante no
// acapara las plazas de los demás (cupo por IP); al rechazar, deja un resumen
// por IP y periodo, no una línea por rechazo.
type contadorConex struct {
	mu    sync.Mutex
	total int
	porIP map[string]int
	max   int
	maxIP int

	rechTotal, rechGlobal, rechIP int64
	rechPorIP                     map[string]int64
	rechSinContar                 int64
}

func nuevoContador(max, maxIP int) *contadorConex {
	return &contadorConex{porIP: map[string]int{}, rechPorIP: map[string]int64{}, max: max, maxIP: maxIP}
}

// admitir dice si cabe una conexión más de ip. Si no, la apunta para el
// resumen y dice por qué.
func (c *contadorConex) admitir(ip string) (bool, string) {
	k := claveIP(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.total >= c.max:
		c.rechGlobal++
	case c.porIP[k] >= c.maxIP:
		c.rechIP++
	default:
		c.total++
		c.porIP[k]++
		return true, ""
	}
	c.rechTotal++
	if _, visto := c.rechPorIP[k]; visto || len(c.rechPorIP) < maxIPsResumen {
		c.rechPorIP[k]++
	} else {
		c.rechSinContar++
	}
	motivo := "total connection limit"
	if c.rechGlobal == 0 || c.porIP[k] >= c.maxIP {
		motivo = "per-IP connection limit"
	}
	return false, motivo
}

func (c *contadorConex) soltar(ip string) {
	k := claveIP(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.total > 0 {
		c.total--
	}
	if c.porIP[k]--; c.porIP[k] <= 0 {
		delete(c.porIP, k)
	}
}

// resumen vacía la cuenta de rechazos del periodo y la devuelve.
func (c *contadorConex) resumen() (total, global, porIP, sinContar int64, ipTop string, deIP int64, ips int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	total, global, porIP, sinContar = c.rechTotal, c.rechGlobal, c.rechIP, c.rechSinContar
	ips = len(c.rechPorIP)
	for k, v := range c.rechPorIP {
		if v > deIP || v == deIP && k < ipTop {
			ipTop, deIP = k, v
		}
	}
	c.rechTotal, c.rechGlobal, c.rechIP, c.rechSinContar = 0, 0, 0, 0
	c.rechPorIP = map[string]int64{}
	return
}

func (c *contadorConex) activas() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

// datosConn: lo que se cuelga de cada conexión TCP (una sesión del registro).
type datosConn struct {
	ip      string
	puerto  int
	session string
}

type claveCtx int

const claveConn claveCtx = 0

func deCtx(ctx context.Context) *datosConn {
	if d, ok := ctx.Value(claveConn).(*datosConn); ok {
		return d
	}
	return &datosConn{}
}

func main() {
	// Sin candado: es una trampa gratis de la Community (paquetes/canal/src/planes.ts).

	cfg := cargarConf()
	semilla := cargarSemilla(cfg)
	arranque := time.Now().UTC()
	reg, err := nuevoRegistrador(cfg.registro, cfg.maxLogDia, cfg.resumen, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not open the log:", err)
		os.Exit(1)
	}
	defer reg.cerrar()

	s := nuevoServidor(cfg, semilla, reg, arranque)

	ln, err := net.Listen("tcp", cfg.escucha)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not listen on", cfg.escucha, ":", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Handler:           s.rutas(),
		ReadHeaderTimeout: 20 * time.Second,
		// Cada petición tiene además su propio plazo para el cuerpo, más corto
		// (envoltorio, leer y tragar): esto es solo el último respaldo.
		ReadTimeout:    plazoBlob + plazoCuerpo,
		WriteTimeout:   10 * time.Minute, // el streaming lento retiene conexiones
		IdleTimeout:    2 * time.Minute,
		MaxHeaderBytes: 32 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			ip, puerto := origen(c.RemoteAddr())
			return context.WithValue(ctx, claveConn, &datosConn{ip: ip, puerto: puerto, session: nuevaSesion()})
		},
		// El error interno no se le cuenta al atacante: nada de trazas de Go.
		ErrorLog: nil,
	}
	// Al cerrarse una conexión, se suelta su plaza en el contador.
	srv.ConnState = func(c net.Conn, estado http.ConnState) {
		if estado == http.StateClosed || estado == http.StateHijacked {
			ip, _ := origen(c.RemoteAddr())
			s.conex.soltar(ip)
		}
	}

	// Mantenimiento del registro (rotado y resúmenes) aunque no lleguen
	// peticiones, y resumen periódico de los rechazos de conexión.
	parar := make(chan struct{})
	var tareas sync.WaitGroup
	tareas.Add(1)
	go func() {
		defer tareas.Done()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-parar:
				return
			case <-t.C:
				s.reg.tic()
				s.volcarRechazos()
			}
		}
	}()

	// Listener con cupo de conexiones: una conexión que no cabe se cierra sin
	// servirla y se cuenta para el resumen.
	lim := &oyenteAcotado{Listener: ln, s: s}

	errSrv := make(chan error, 1)
	go func() { errSrv <- srv.Serve(lim) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sig:
	case err := <-errSrv:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, "servidor:", err)
		}
	}

	s.parando.Store(true)
	close(parar)
	ctx, cancelar := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelar()
	_ = srv.Shutdown(ctx)
	tareas.Wait()
	s.volcarRechazos()
	s.reg.resumirAhora()
}

// oyenteAcotado envuelve el Listener para aplicar el cupo de conexiones antes
// de que http.Server sirva nada: lo que no cabe se cierra y se resume.
type oyenteAcotado struct {
	net.Listener
	s *servidor
}

func (o *oyenteAcotado) Accept() (net.Conn, error) {
	for {
		c, err := o.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _ := origen(c.RemoteAddr())
		if ok, _ := o.s.conex.admitir(ip); ok {
			return c, nil
		}
		// Sin respuesta, como un servidor saturado: se cierra y se cuenta.
		_ = c.Close()
	}
}

// volcarRechazos deja, si hubo, una línea de resumen de las conexiones
// rechazadas por tope en el periodo.
func (s *servidor) volcarRechazos() {
	total, global, porIP, sinContar, ipTop, deIP, ips := s.conex.resumen()
	if total == 0 {
		return
	}
	s.reg.escribir(evento{
		EventID:       evRechazos,
		SrcIP:         ipTop,
		Rechazadas:    total,
		PorTopeGlobal: global,
		PorTopeIP:     porIP,
		DeSuIP:        deIP,
		IPsDistintas:  ips,
		IPsSinContar:  sinContar,
		Activas:       s.conex.activas(),
		Aviso:         "connections rejected by limit in this period",
	})
}

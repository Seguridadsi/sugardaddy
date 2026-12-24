// SPDX-License-Identifier: AGPL-3.0-only

package actualizador

// Cortafuegos estricto de la máquina (docs/diseno/cortafuegos-anfitrion.md, plan
// de fortificación §1.3). El actualizador pregunta a la consola si está encendido y
// con qué (la lista de la consola, el SSH de administración, la salida), junta los
// puertos que Docker publica para el nodo y sus trampas, y lanza el auxiliar
// «cortafuegos-anfitrion» (red de la máquina, NET_ADMIN, nada más) que deja la
// tabla nftables «inet sugardaddy».
//
// Interruptor de hombre muerto: el auxiliar aplica y espera hasta Plazo a que el
// actualizador escriba la huella en cortafuegos-anfitrion/confirmado. El
// actualizador solo la escribe si, con las reglas nuevas puestas, sigue hablando
// con la consola y (con la salida restringida) llega al panel o al proxy. Si no, o
// si el actualizador se cae a medias, el auxiliar vuelve solo a la tabla de antes.
//
// La última tabla confirmada queda en cortafuegos-anfitrion/reglas.nft: el appliance
// la carga al arrancar, antes que Docker (sugardaddy-cortafuegos.service).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/cortafuegos"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
)

// CarpetaEstricto, dentro de la carpeta del nodo: la confirmación, las reglas
// confirmadas y las IP resueltas de los destinos.
const CarpetaEstricto = "cortafuegos-anfitrion"

// NombreCortafuegosAnfitrion es el contenedor del auxiliar; su nombre hace de cerrojo.
const NombreCortafuegosAnfitrion = "sugardaddy-cortafuegos-anfitrion"

// RepasoEstricto: cada cuánto se vuelve a mirar la tabla aunque nada cambie (un
// reinicio o un «nft flush ruleset» la quitan).
const RepasoEstricto = 5 * time.Minute

// EsperaRevertida: lo que se espera antes de volver a probar una tabla que no se
// confirmó, y que se dobla con cada fallo seguido de la misma (hasta EsperaMaxima).
// Antes, la siguiente vuelta (unos 30 s) la volvía a poner: con una tabla que no
// puede confirmarse, la máquina pasaba tres cuartas partes del tiempo con ella puesta
// sin confirmar (visto en una VM de Azure el 2026-11-25, con la salida restringida).
// Una tabla distinta (otro ajuste, otra lista) se prueba enseguida.
const (
	EsperaRevertida = 15 * time.Minute
	EsperaMaxima    = 2 * time.Hour
)

// PlazoEstricto por defecto: lo que espera el auxiliar a la confirmación.
const PlazoEstricto = 90 * time.Second

// VidaResueltas: una IP de un destino se sigue permitiendo este tiempo después de
// verla por última vez (los CDN rotan sus direcciones).
const VidaResueltas = 24 * time.Hour

// Topes de lo que se resuelve: la lista sale de la consola y los nombres, de un DNS. La
// tabla acepta 512 destinos en total (cortafuegos.maxDestinos): ni una lista más larga
// se resuelve ni un nombre se queda con las direcciones de los demás.
const (
	MaxDestinosLista = 512
	MaxIPPorDestino  = 16
)

// ConfigEstricto es lo que contesta GET /api/actualizador/anfitrion.
type ConfigEstricto struct {
	Estricto   bool `json:"estricto"`
	Emergencia bool `json:"emergencia"`
	Consola    struct {
		Estado string   `json:"estado"` // pendiente, restringida o abierta
		Redes  []string `json:"redes"`
	} `json:"consola"`
	SSH struct {
		Puerto int      `json:"puerto"`
		Redes  []string `json:"redes"`
	} `json:"ssh"`
	Salida struct {
		Restringida bool     `json:"restringida"`
		Destinos    []string `json:"destinos"` // host:puerto
		// DestinosUDP: host:puerto de las salidas syslog por UDP (docs/diseno/cortafuegos-anfitrion.md
		// §1). Aparte: un actualizador de antes no lo conoce y sigue con lo demás.
		DestinosUDP []string `json:"destinosUdp,omitempty"`
		Comprobar   []string `json:"comprobar"` // host:puerto que tiene que responder para confirmar
	} `json:"salida"`
	Plazo int `json:"plazo"` // segundos; 0, el de serie
}

// prefijoUDP marca, dentro de la lista que se resuelve, un destino UDP.
const prefijoUDP = "udp/"

// RutaAnfitrionNodo es donde pregunta y cuenta el actualizador del nodo;
// RutaAnfitrionSensor, el de un sensor remoto (con el token del sensor). Debajo
// cuelgan /cortafuegos y /auditoria.
const (
	RutaAnfitrionNodo   = "/api/actualizador/anfitrion"
	RutaAnfitrionSensor = "/api/sensor/anfitrion"
)

// EstrictoNodo lleva la cuenta entre vueltas. Sirve igual para un sensor remoto
// (despliegue/sensor-remoto): Ruta RutaAnfitrionSensor y SinConsola.
type EstrictoNodo struct {
	Docker    *docker.Cliente
	Consola   string
	Token     string
	HTTP      *http.Client
	Local     string // la carpeta del nodo en este contenedor
	Anfitrion string // la misma carpeta vista desde la máquina
	Log       func(string, ...any)
	// Ruta en la consola (RutaAnfitrionNodo si vacía).
	Ruta string
	// SinConsola: en esta máquina no hay consola (un sensor remoto). No se abre su puerto.
	SinConsola bool
	// Propios: host:puerto a los que este actualizador sale siempre (la copia estática
	// de la marca de tiempo y las imágenes retiradas; en un sensor remoto, su consola).
	// Con la salida restringida se añaden a lo que dice la consola: lo que el propio
	// nodo necesita no depende de que alguien lo escriba en una lista.
	Propios []string
	// Proxy (host:puerto) por el que sale este actualizador, si hay uno. Con la salida
	// restringida se deja y es lo que se comprueba antes de confirmar.
	Proxy string

	// Dobles para las pruebas.
	Publicados func(ctx context.Context) ([]cortafuegos.Publicado, error)
	// Redes: los puentes del nodo y las IP de las trampas con IP propia (S-02, S-01).
	Redes    func(ctx context.Context) (puentes, propias []string, err error)
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	Marcar   func(ctx context.Context, direccion string) error
	Lanzar   func(ctx context.Context, imagen string, env []string, confirmar func(huella string) bool) cortafuegos.ResultadoEstricto
	Ahora    func() time.Time

	huella        string
	cuando        time.Time
	fallida       string // la última tabla que no se confirmó
	fallidaEn     time.Time
	fallos        int // fallos seguidos de esa misma tabla
	estado        string
	ultimoDetalle string
	registrado    string
	resueltoEn    time.Time
}

func (e *EstrictoNodo) ahora() time.Time {
	if e.Ahora != nil {
		return e.Ahora()
	}
	return time.Now()
}

var errSinRutaAnfitrion = errors.New("the console does not manage the host firewall yet")

// Vuelta aplica (o quita) la tabla si toca y le cuenta a la consola cómo ha quedado.
func (e *EstrictoNodo) Vuelta(ctx context.Context) error {
	env, _ := LeerEnv(filepath.Join(e.Local, ".env"))
	// Quien no quiere que Sugardaddy toque su máquina pone él sus reglas.
	if env["AISLAMIENTO_ANFITRION"] == "no" {
		return nil
	}
	emergencia := e.hayEmergencia()
	cfg, err := e.pedir(ctx)
	if err != nil {
		if errors.Is(err, errSinRutaAnfitrion) {
			return nil
		}
		// Sin consola no se cambia nada, salvo la salida de emergencia, que no depende de ella.
		if emergencia && e.estado != cortafuegos.EstrictoQuitado && e.estado != cortafuegos.EstrictoSuspendido {
			r := e.quitar(ctx)
			e.anotar(cortafuegos.EstrictoSuspendido, "emergency file: "+r.Detalle, "")
		}
		return err
	}
	switch {
	case emergencia || cfg.Emergencia:
		if e.estado != cortafuegos.EstrictoSuspendido {
			r := e.quitar(ctx)
			e.anotar(cortafuegos.EstrictoSuspendido, "console opened in an emergency: strict host firewall suspended ("+r.Detalle+")", "")
		}
	case !cfg.Estricto:
		if e.estado != cortafuegos.EstrictoQuitado {
			r := e.quitar(ctx)
			e.anotar(r.Estado, r.Detalle, "")
		}
	default:
		if err := e.aplicar(ctx, env, cfg); err != nil {
			e.anotar(cortafuegos.ConError, err.Error(), "")
		}
	}
	return e.informar(ctx)
}

func (e *EstrictoNodo) hayEmergencia() bool {
	st, err := os.Stat(filepath.Join(e.Local, FicheroAbrir))
	return err == nil && e.ahora().Sub(st.ModTime()) <= VidaEmergencia
}

// espera: lo que falta antes de volver a probar la tabla que no se confirmó.
func (e *EstrictoNodo) espera() time.Duration {
	d := EsperaRevertida
	for i := 1; i < e.fallos && d < EsperaMaxima; i++ {
		d *= 2
	}
	return min(d, EsperaMaxima)
}

func (e *EstrictoNodo) anotar(estado, detalle, huella string) {
	if estado != cortafuegos.EstrictoAplicado {
		e.huella = ""
	} else {
		e.huella = huella
	}
	switch {
	case estado == cortafuegos.EstrictoRevertido && huella != "":
		if huella == e.fallida {
			e.fallos++
		} else {
			e.fallida, e.fallos = huella, 1
		}
		e.fallidaEn = e.ahora()
	case estado == cortafuegos.EstrictoAplicado:
		e.fallida, e.fallos = "", 0
	}
	e.estado, e.cuando = estado, e.ahora()
	if e.Log != nil && estado+detalle != e.registrado {
		e.registrado = estado + detalle
		e.Log("strict host firewall", "estado", estado, "detalle", detalle)
	}
	e.ultimoDetalle = detalle
}

// Estado devuelve el último estado anotado (para las pruebas y el informe).
func (e *EstrictoNodo) Estado() string { return e.estado }

func (e *EstrictoNodo) aplicar(ctx context.Context, env map[string]string, cfg ConfigEstricto) error {
	puerto := 443
	if p, err := strconv.Atoi(strings.TrimSpace(env["CONSOLA_PUERTO"])); err == nil {
		puerto = p
	}
	publicados := e.Publicados
	if publicados == nil {
		publicados = e.publicadosDocker
	}
	pub, err := publicados(ctx)
	if err != nil {
		return fmt.Errorf("published ports: %w", err)
	}
	redes := e.Redes
	if redes == nil && e.Docker != nil {
		redes = e.redesDocker
	}
	var puentes, propias []string
	if redes != nil {
		if puentes, propias, err = redes(ctx); err != nil {
			return fmt.Errorf("node networks: %w", err)
		}
	}
	est := cortafuegos.Estricto{
		Consola:        cortafuegos.ConsolaEstricta{Puerto: puerto, Abierta: cfg.Consola.Estado != "restringida", Redes: cfg.Consola.Redes},
		Publicados:     pub,
		Puentes:        puentes,
		TrampasPropias: propias,
	}
	if e.SinConsola {
		est.Consola = cortafuegos.ConsolaEstricta{}
	}
	if est.Consola.Abierta {
		est.Consola.Redes = nil
	}
	if len(cfg.SSH.Redes) > 0 {
		est.SSH = cortafuegos.SSHEstricto{Puerto: cfg.SSH.Puerto, Redes: cfg.SSH.Redes}
		if est.SSH.Puerto == 0 {
			est.SSH.Puerto = 22
		}
	}
	if cfg.Salida.Restringida {
		lista := append(append([]string{}, cfg.Salida.Destinos...), e.Propios...)
		if e.Proxy != "" {
			lista = append(lista, e.Proxy)
		}
		for _, d := range cfg.Salida.DestinosUDP {
			lista = append(lista, prefijoUDP+strings.TrimSpace(d))
		}
		ds, err := e.destinos(ctx, unicos(lista))
		if err != nil {
			return err
		}
		est.Salida = cortafuegos.SalidaEstricta{Restringida: true, Destinos: ds}
	}
	huella, err := cortafuegos.HuellaEstricto(est)
	if err != nil {
		return err
	}
	if huella == e.huella && e.ahora().Sub(e.cuando) < RepasoEstricto {
		return nil
	}
	if huella == e.fallida && e.ahora().Sub(e.fallidaEn) < e.espera() {
		return nil
	}
	plazo := PlazoEstricto
	if cfg.Plazo >= 30 && cfg.Plazo <= 600 {
		plazo = time.Duration(cfg.Plazo) * time.Second
	}
	b, _ := json.Marshal(est)
	confirmar := e.confirmador(cfg)
	lanzar := e.Lanzar
	if lanzar == nil {
		lanzar = e.lanzar
	}
	carpeta := filepath.Join(e.Local, CarpetaEstricto)
	if err := os.MkdirAll(carpeta, 0o700); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(carpeta, "confirmado"))
	versiones, _ := LeerEnv(filepath.Join(e.Local, "versiones.env"))
	imagen := versiones["ACTUALIZADOR_IMAGEN"]
	if imagen == "" {
		return errors.New("versiones.env does not say which updater image to use for the host firewall helper")
	}
	r := lanzar(ctx, imagen, []string{"ESTRICTO=" + string(b), "ESTRICTO_PLAZO=" + strconv.Itoa(int(plazo/time.Second))}, confirmar)
	e.anotar(r.Estado, r.Detalle, r.Huella)
	if r.Estado == cortafuegos.EstrictoAplicado {
		if t, err := cortafuegos.ReglasEstricto(est); err == nil {
			_ = escribirAtomico(filepath.Join(carpeta, "reglas.nft"), []byte(t), 0o600)
		}
	} else {
		// Lo que no se ha confirmado no se carga al arrancar.
		_ = os.Remove(filepath.Join(carpeta, "reglas.nft"))
	}
	return nil
}

func unicos(l []string) []string {
	vistos := map[string]bool{}
	var r []string
	for _, x := range l {
		x = strings.TrimSpace(x)
		if x != "" && !vistos[x] {
			vistos[x] = true
			r = append(r, x)
		}
	}
	return r
}

// DestinoDeURL da el host:puerto de una URL http(s) («» si no lo es): para Propios y Proxy.
func DestinoDeURL(texto string) string {
	u, err := url.Parse(strings.TrimSpace(texto))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return ""
	}
	p := u.Port()
	if p == "" {
		p = "443"
		if u.Scheme == "http" {
			p = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), p)
}

func (e *EstrictoNodo) ruta() string {
	if e.Ruta != "" {
		return e.Ruta
	}
	return RutaAnfitrionNodo
}

// confirmador: con las reglas nuevas puestas, ¿sigue el nodo hablando con su
// consola y, con la salida restringida, llega a lo que tiene que llegar? Si sí,
// escribe la huella para el auxiliar.
func (e *EstrictoNodo) confirmador(cfg ConfigEstricto) func(huella string) bool {
	return func(huella string) bool {
		ctx, cancelar := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelar()
		if _, err := e.pedir(ctx); err != nil {
			return false
		}
		comprobar := cfg.Salida.Comprobar
		if e.Proxy != "" {
			comprobar = []string{e.Proxy}
		}
		if cfg.Salida.Restringida && len(comprobar) > 0 {
			marcar := e.Marcar
			if marcar == nil {
				marcar = func(ctx context.Context, d string) error {
					c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", d)
					if err == nil {
						c.Close()
					}
					return err
				}
			}
			alguno := false
			for _, d := range comprobar {
				if marcar(ctx, d) == nil {
					alguno = true
					break
				}
			}
			if !alguno {
				return false
			}
		}
		return escribirAtomico(filepath.Join(e.Local, CarpetaEstricto, "confirmado"), []byte(huella), 0o600) == nil
	}
}

func (e *EstrictoNodo) quitar(ctx context.Context) cortafuegos.ResultadoEstricto {
	_ = os.Remove(filepath.Join(e.Local, CarpetaEstricto, "reglas.nft"))
	versiones, _ := LeerEnv(filepath.Join(e.Local, "versiones.env"))
	imagen := versiones["ACTUALIZADOR_IMAGEN"]
	if imagen == "" {
		return cortafuegos.ResultadoEstricto{Estado: cortafuegos.ConError, Detalle: "versiones.env does not say which updater image to use"}
	}
	lanzar := e.Lanzar
	if lanzar == nil {
		lanzar = e.lanzar
	}
	return lanzar(ctx, imagen, []string{"ESTRICTO_QUITAR=1"}, nil)
}

// publicadosDocker: los puertos que Docker publica en la máquina para los
// servicios del nodo y para las trampas. Lo de otros contenedores no pasa.
func (e *EstrictoNodo) publicadosDocker(ctx context.Context) ([]cortafuegos.Publicado, error) {
	var r []cortafuegos.Publicado
	for _, et := range []string{EtiquetaServicio, "sugardaddy.trampa"} {
		l, err := e.Docker.ListarConEtiqueta(ctx, et)
		if err != nil {
			return nil, err
		}
		r = append(r, PublicadosDe(l)...)
	}
	return r, nil
}

// redesDocker lee de Docker los puentes del nodo y las IP de las trampas con IP propia.
func (e *EstrictoNodo) redesDocker(ctx context.Context) ([]string, []string, error) {
	servicios, err := e.Docker.ListarConEtiqueta(ctx, EtiquetaServicio)
	if err != nil {
		return nil, nil, err
	}
	trampas, err := e.Docker.ListarConEtiqueta(ctx, "sugardaddy.trampa")
	if err != nil {
		return nil, nil, err
	}
	redes := map[string]docker.Red{}
	for _, l := range [][]docker.Contenedor{servicios, trampas} {
		for _, c := range l {
			for _, p := range c.NetworkSettings.Networks {
				if p.NetworkID == "" {
					continue
				}
				if _, ya := redes[p.NetworkID]; ya {
					continue
				}
				r, err := e.Docker.InspeccionarRed(ctx, p.NetworkID)
				if docker.NoExiste(err) {
					continue // se ha quitado entre la lista y la inspección
				}
				if err != nil {
					return nil, nil, err
				}
				redes[p.NetworkID] = r
			}
		}
	}
	puentes, propias := RedesDelNodo(servicios, trampas, redes)
	return puentes, propias, nil
}

// RedesDelNodo saca, de los contenedores del nodo y de sus trampas y de las redes a las
// que están unidos (por id), dos cosas para el cortafuegos estricto:
//
//   - puentes: la interfaz de cada red «bridge» de los servicios del nodo (la que fija
//     com.docker.network.bridge.name, o «br-» y los 12 primeros del id, como la nombra
//     Docker). Nunca una red en la que haya una trampa, ni un puente sd-trampas*: solo
//     desde estos puentes llegan los contenedores a la consola y a los publicados (S-02).
//   - propias: las IP de las trampas unidas a una red macvlan o ipvlan (el modo «IP
//     propia»), también la fija de una parada, para tirar lo que venga de ellas (S-01).
func RedesDelNodo(servicios, trampas []docker.Contenedor, redes map[string]docker.Red) (puentes, propias []string) {
	conTrampa := map[string]bool{}
	vistas := map[string]bool{}
	for _, c := range trampas {
		for _, p := range c.NetworkSettings.Networks {
			conTrampa[p.NetworkID] = true
			r, ok := redes[p.NetworkID]
			if !ok || (r.Driver != "macvlan" && r.Driver != "ipvlan") {
				continue
			}
			ips := []string{p.IPAddress, p.GlobalIPv6Address}
			if p.IPAMConfig != nil {
				ips = append(ips, p.IPAMConfig.IPv4Address, p.IPAMConfig.IPv6Address)
			}
			for _, ip := range ips {
				if a, err := netip.ParseAddr(ip); err == nil && !vistas[a.String()] {
					vistas[a.String()] = true
					propias = append(propias, a.String())
				}
			}
		}
	}
	vistos := map[string]bool{}
	for _, c := range servicios {
		for _, p := range c.NetworkSettings.Networks {
			r, ok := redes[p.NetworkID]
			if !ok || r.Driver != "bridge" || conTrampa[p.NetworkID] {
				continue
			}
			nombre := r.Options[docker.OpcionNombrePuente]
			if nombre == "" {
				if len(p.NetworkID) < 12 {
					continue
				}
				nombre = "br-" + p.NetworkID[:12]
			}
			if strings.HasPrefix(nombre, cortafuegos.PrefijoPuenteTrampas) || vistos[nombre] {
				continue
			}
			vistos[nombre] = true
			puentes = append(puentes, nombre)
		}
	}
	sort.Strings(puentes)
	sort.Strings(propias)
	return puentes, propias
}

// PublicadosDe saca los puertos publicados de una lista de contenedores.
func PublicadosDe(l []docker.Contenedor) []cortafuegos.Publicado {
	var r []cortafuegos.Publicado
	for _, c := range l {
		for _, p := range c.Ports {
			if p.PublicPort > 0 && (p.Type == "tcp" || p.Type == "udp") {
				r = append(r, cortafuegos.Publicado{Proto: p.Type, Puerto: p.PublicPort})
			}
		}
	}
	return r
}

type resueltas map[string]map[string]time.Time // destino → IP → vista por última vez

// destinos resuelve los host:puerto de la lista (cada diez minutos) y devuelve
// las IP vistas en las últimas 24 horas, para que un CDN que rota no deje la
// salida cortada ni cambie la tabla en cada vuelta.
// metadatosNube: servicios de metadatos fuera del enlace local (Alibaba, AWS IPv6).
var metadatosNube = []netip.Addr{netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("fd00:ec2::254")}

// DireccionNoAbrible dice si una dirección nunca debe entrar en la lista de salida del
// cortafuegos del anfitrión, venga de un nombre resuelto o escrita a mano: sin especificar,
// bucle, enlace local (incluido 169.254.169.254), multidifusión y metadatos de nube.
func DireccionNoAbrible(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsInterfaceLocalMulticast() {
		return true
	}
	for _, m := range metadatosNube {
		if a == m {
			return true
		}
	}
	return false
}

func (e *EstrictoNodo) destinos(ctx context.Context, lista []string) ([]cortafuegos.Destino, error) {
	if len(lista) > MaxDestinosLista {
		return nil, fmt.Errorf("too many outbound destinations (%d, at most %d)", len(lista), MaxDestinosLista)
	}
	_ = os.MkdirAll(filepath.Join(e.Local, CarpetaEstricto), 0o700)
	ruta := filepath.Join(e.Local, CarpetaEstricto, "resueltas.json")
	res := resueltas{}
	if b, err := os.ReadFile(ruta); err == nil {
		_ = json.Unmarshal(b, &res)
	}
	ahora := e.ahora()
	resolver := e.Resolver
	if resolver == nil {
		resolver = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	refrescar := ahora.Sub(e.resueltoEn) >= 10*time.Minute
	vivos := map[string]bool{}
	var r []cortafuegos.Destino
	for _, d := range lista {
		proto := ""
		hp := strings.TrimSpace(d)
		if rest, ok := strings.CutPrefix(hp, prefijoUDP); ok {
			proto, hp = "udp", rest
		}
		host, ps, err := net.SplitHostPort(hp)
		p, errP := strconv.Atoi(ps)
		if err != nil || errP != nil || p < 1 || p > 65535 || host == "" {
			return nil, fmt.Errorf("invalid outbound destination %q", d)
		}
		vivos[d] = true
		if a, err := netip.ParseAddr(host); err == nil {
			if DireccionNoAbrible(a) {
				return nil, fmt.Errorf("invalid outbound destination %q: address never opened", d)
			}
			r = append(r, cortafuegos.Destino{IP: a.Unmap().String(), Puerto: p, Proto: proto})
			continue
		}
		if res[d] == nil {
			res[d] = map[string]time.Time{}
		}
		if refrescar || len(res[d]) == 0 {
			rctx, cancelar := context.WithTimeout(ctx, 5*time.Second)
			ips, err := resolver(rctx, host)
			cancelar()
			if err == nil {
				// Ordenadas y las primeras: la misma respuesta da la misma tabla.
				// Un DNS hostil no abre metadatos de nube, enlace local ni bucle, ni rompe
				// la tabla entera con una dirección que el cortafuegos rechaza.
				buenas := ips[:0:0]
				for _, a := range ips {
					if DireccionNoAbrible(a) {
						if e.Log != nil {
							e.Log("strict host firewall: ignoring an address that is never opened", "destino", d, "ip", a.String())
						}
						continue
					}
					buenas = append(buenas, a)
				}
				ips = buenas
				sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
				if len(ips) > MaxIPPorDestino {
					ips = ips[:MaxIPPorDestino]
				}
				for _, a := range ips {
					res[d][a.Unmap().String()] = ahora
				}
			} else if e.Log != nil {
				e.Log("strict host firewall: cannot resolve an outbound destination", "destino", d, "err", err)
			}
		}
		for ip, visto := range res[d] {
			if ahora.Sub(visto) > VidaResueltas {
				delete(res[d], ip)
			}
		}
		// Con la rotación de 24 h pueden juntarse más: se quedan las vistas más recientes.
		for len(res[d]) > MaxIPPorDestino {
			vieja := ""
			for ip, visto := range res[d] {
				if vieja == "" || visto.Before(res[d][vieja]) || (visto.Equal(res[d][vieja]) && ip > vieja) {
					vieja = ip
				}
			}
			delete(res[d], vieja)
		}
		for ip := range res[d] {
			r = append(r, cortafuegos.Destino{IP: ip, Puerto: p, Proto: proto})
		}
	}
	for d := range res {
		if !vivos[d] {
			delete(res, d)
		}
	}
	if refrescar {
		e.resueltoEn = ahora
	}
	if b, err := json.Marshal(res); err == nil {
		_ = escribirAtomico(ruta, b, 0o600)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].IP+strconv.Itoa(r[i].Puerto) < r[j].IP+strconv.Itoa(r[j].Puerto) })
	return r, nil
}

func (e *EstrictoNodo) pedir(ctx context.Context) (ConfigEstricto, error) {
	var c ConfigEstricto
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.Consola+e.ruta(), nil)
	req.Header.Set("Authorization", "Bearer "+e.Token)
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return c, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return c, errSinRutaAnfitrion
	}
	if resp.StatusCode != http.StatusOK {
		return c, fmt.Errorf("consola: %s", resp.Status)
	}
	return c, json.NewDecoder(io.LimitReader(resp.Body, topeRespuestaConsola)).Decode(&c)
}

// informar le cuenta a la consola el último estado (en cada vuelta: la consola deja
// de darlo por bueno si pasan diez minutos sin noticias).
func (e *EstrictoNodo) informar(ctx context.Context) error {
	if e.estado == "" {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"estado": e.estado, "detalle": e.ultimoDetalle, "huella": e.huella})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.Consola+e.ruta()+"/cortafuegos", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+e.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("consola: %s", resp.Status)
	}
	return nil
}

// lanzar arranca el auxiliar y, mientras espera a que termine, va pasándole la
// confirmación (el auxiliar la lee del fichero, cada segundo).
func (e *EstrictoNodo) lanzar(ctx context.Context, imagen string, env []string, confirmar func(string) bool) cortafuegos.ResultadoEstricto {
	fallo := func(m string, err error) cortafuegos.ResultadoEstricto {
		return cortafuegos.ResultadoEstricto{Estado: cortafuegos.ConError, Detalle: m + ": " + err.Error()}
	}
	if !RutaDatosValida(e.Anfitrion) {
		return cortafuegos.ResultadoEstricto{Estado: cortafuegos.ConError, Detalle: "NODO_DIR is not a plain path"}
	}
	if err := e.Docker.Borrar(ctx, NombreCortafuegosAnfitrion); err != nil && !docker.NoExiste(err) {
		return fallo("previous host firewall helper", err)
	}
	if err := e.Docker.AsegurarImagen(ctx, imagen); err != nil {
		return fallo("updater image", err)
	}
	id, err := e.Docker.Crear(ctx, NombreCortafuegosAnfitrion, ConfigCortafuegosAnfitrion(imagen, env, filepath.Join(e.Anfitrion, CarpetaEstricto)))
	if err != nil {
		return fallo("host firewall helper", err)
	}
	defer func() { _ = e.Docker.Borrar(context.WithoutCancel(ctx), id) }()
	if err := e.Docker.Arrancar(ctx, id); err != nil {
		return fallo("host firewall helper", err)
	}
	espera, cancelar := context.WithTimeout(ctx, 12*time.Minute)
	defer cancelar()
	fin := make(chan struct{})
	if confirmar != nil {
		go func() {
			// La huella que espera el auxiliar es la de las reglas que genera él: la
			// misma que calcula aquí cortafuegos.HuellaEstricto con el mismo estado.
			var est cortafuegos.Estricto
			for _, v := range env {
				if t, ok := strings.CutPrefix(v, "ESTRICTO="); ok {
					_ = json.Unmarshal([]byte(t), &est)
				}
			}
			huella, err := cortafuegos.HuellaEstricto(est)
			if err != nil {
				return
			}
			for {
				select {
				case <-fin:
					return
				case <-espera.Done():
					return
				case <-time.After(2 * time.Second):
				}
				if confirmar(huella) {
					return
				}
			}
		}()
	}
	codigo, err := e.Docker.Esperar(espera, id)
	close(fin)
	if err != nil {
		return fallo("host firewall helper", err)
	}
	salida, _ := e.Docker.Salida(ctx, id, 20)
	return LeerResultadoEstricto(salida, codigo)
}

// LeerResultadoEstricto saca el resultado de la última línea JSON del auxiliar.
func LeerResultadoEstricto(salida string, codigo int) cortafuegos.ResultadoEstricto {
	lineas := strings.Split(strings.TrimSpace(salida), "\n")
	for i := len(lineas) - 1; i >= 0; i-- {
		var r cortafuegos.ResultadoEstricto
		if json.Unmarshal([]byte(lineas[i]), &r) == nil && r.Estado != "" {
			return r
		}
	}
	return cortafuegos.ResultadoEstricto{Estado: cortafuegos.ConError, Detalle: fmt.Sprintf("the host firewall helper ended with code %d and said nothing", codigo)}
}

// ConfigCortafuegosAnfitrion es el auxiliar: red de la máquina, NET_ADMIN y NET_RAW,
// y la carpeta de la confirmación, solo de lectura. Nada más.
func ConfigCortafuegosAnfitrion(imagen string, env []string, carpetaAnfitrion string) map[string]any {
	c := ConfigCortafuegos(imagen, cortafuegos.Pedido{})
	c["Cmd"] = []string{"cortafuegos-anfitrion"}
	c["Env"] = env
	c["Labels"] = map[string]string{"sugardaddy.auxiliar": "cortafuegos-anfitrion"}
	hc := c["HostConfig"].(map[string]any)
	hc["Binds"] = []string{carpetaAnfitrion + ":/confirmar:ro"}
	return c
}

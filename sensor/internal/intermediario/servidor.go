// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/discos"
	"github.com/kinomakino/sugardaddy/sensor/internal/docker"
	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// CabeceraManifiesto lleva, en la creación de una trampa, su manifiesto en JSON y
// en base64: el que el sensor recibe de la consola y sd-motor mide contra el
// catálogo firmado. Docker la ignora, así que el sensor la manda siempre.
const CabeceraManifiesto = "X-Sugardaddy-Manifiesto"

// Rutas propias de sd-motor, fuera de la forma de Docker.
const (
	RutaAislamiento = "/sd/v1/aislamiento"
	RutaDiscos      = "/sd/v1/discos"
	// RutaEventos: los eventos de falta de memoria (oom) de las trampas. Ver eventos.go.
	RutaEventos = "/events"
)

// Servidor atiende el socket de sd-motor y reenvía a Docker lo que deja pasar.
type Servidor struct {
	// Docker: el socket del motor de verdad.
	Docker string
	Reglas Reglas
	// UsarRunsc: gVisor si el motor lo tiene (por defecto, sí).
	UsarRunsc bool
	// AppArmor: el perfil que ha cargado el instalador ("" si ninguno).
	AppArmor string
	// Discos atiende la petición de discos (nil: esta máquina no los da así).
	Discos *Discos
	// Llamadas da la lista seccomp firmada de un módulo (nil: el perfil común).
	Llamadas func(modulo string) []string
	// RedSimulador pone (puertos y alcance) o quita (sin puertos) la tabla nftables que
	// limita la red del simulador (cortafuegos.AplicarSimulador). nil: este nodo no la sabe
	// poner y el simulador no arranca.
	RedSimulador func(ctx context.Context, puertos []int, alcance []netip.Prefix, rele []netip.Addr) error
	// Observar: solo en el banco. Las trampas apuntan cada llamada en el registro
	// del núcleo (PerfilObservacion), con runc. Vistas: las ya apuntadas.
	Observar bool
	Vistas   []string

	cliente *http.Client
	proxy   *httputil.ReverseProxy
	una     sync.Once

	// flujos: los /events abiertos a la vez (eventos.go).
	flujos atomic.Int32

	mu          sync.Mutex
	aislamiento *Aislamiento
	cuando      time.Time
}

func (s *Servidor) preparar() {
	s.una.Do(func() {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", s.Docker)
			},
		}
		s.cliente = &http.Client{Transport: tr, Timeout: time.Minute}
		s.proxy = &httputil.ReverseProxy{
			Rewrite: func(p *httputil.ProxyRequest) {
				p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = "http", "docker", "docker"
				p.Out.Header.Del(CabeceraManifiesto)
				p.Out.Header.Del(CabeceraSimulacion)
			},
			Transport:     tr,
			FlushInterval: -1,
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				escribirError(w, http.StatusBadGateway, "sd-motor: the container engine does not answer: "+err.Error())
			},
		}
		if s.Reglas.UsuarioImagen == nil {
			s.Reglas.UsuarioImagen = s.usuarioImagen
		}
		if s.Reglas.VolumenesImagen == nil {
			s.Reglas.VolumenesImagen = s.volumenesImagen
		}
		if s.Reglas.TrampaDe == nil {
			s.Reglas.TrampaDe = s.trampaDe
		}
	})
}

// La versión de la API delante de cada ruta (/v1.43/containers/…).
var prefijoVersion = regexp.MustCompile(`^/v[0-9]+\.[0-9]+`)

var (
	rutaContenedor = regexp.MustCompile(`^/containers/([^/]+)(/(json|start|stop|wait|logs|archive|kill))?$`)
	rutaRed        = regexp.MustCompile(`^/networks/([^/]+)(/(connect|disconnect))?$`)
	rutaImagen     = regexp.MustCompile(`^/images/(.+)/json$`)
	rutaVolumen    = regexp.MustCompile(`^/volumes/([^/]+)$`)
)

func (s *Servidor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.preparar()
	ruta := prefijoVersion.ReplaceAllString(r.URL.Path, "")
	err := versionAdmitida(r.URL.Path)
	if err == nil {
		err = s.decidir(w, r, ruta)
	}
	if err == nil || err == errRespondido {
		return
	}
	var rz *Rechazo
	if errors.As(err, &rz) {
		slog.Warn("sd-motor: request refused", "metodo", r.Method, "ruta", ruta, "codigo", rz.Codigo, "motivo", rz.Texto)
		escribirError(w, http.StatusForbidden, rz.Error()+" ["+rz.Codigo+"]")
		return
	}
	escribirError(w, http.StatusBadGateway, "sd-motor: "+err.Error())
}

// decidir deja pasar (reenviando) o devuelve el rechazo. Lo que no está aquí no existe.
func (s *Servidor) decidir(w http.ResponseWriter, r *http.Request, ruta string) error {
	m := r.Method
	switch {
	case m == http.MethodGet && ruta == RutaAislamiento:
		a, err := s.Aislamiento(r.Context())
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "application/json")
		return json.NewEncoder(w).Encode(a)
	case m == http.MethodGet && ruta == RutaEventos:
		return s.eventos(w, r)
	case m == http.MethodPost && ruta == RutaPerforar:
		return s.perforar(w, r)
	case m == http.MethodPost && ruta == RutaBorrarRegistros:
		return s.borrarRegistros(w, r)
	case m == http.MethodPost && ruta == RutaDiscos:
		if s.Discos == nil {
			return rechazar("this machine has no disk service")
		}
		return s.Discos.Atender(w, r)
	case (m == http.MethodGet || m == http.MethodHead) && (ruta == "/_ping" || ruta == "/version"):
	case m == http.MethodGet && ruta == "/info":
		return s.info(w, r)
	case m == http.MethodGet && ruta == "/containers/json":
		if !filtraNuestras(r.URL.Query().Get("filters")) {
			return rechazar("only the sensor's containers can be listed")
		}
	case m == http.MethodPost && ruta == "/containers/create":
		return s.crear(w, r)
	case rutaContenedor.MatchString(ruta):
		g := rutaContenedor.FindStringSubmatch(ruta)
		accion := g[3]
		permitido := (m == http.MethodDelete && accion == "") ||
			(m == http.MethodGet && (accion == "json" || accion == "logs" || accion == "archive")) ||
			(m == http.MethodHead && accion == "archive") ||
			(m == http.MethodPost && (accion == "start" || accion == "stop" || accion == "wait" || accion == "kill"))
		if !permitido {
			return rechazar("%s on a container is not allowed", strings.TrimSpace(m+" "+accion))
		}
		if m == http.MethodPost || m == http.MethodDelete {
			if err := sinCuerpo(r); err != nil {
				return err
			}
		}
		if err := s.esNuestro(r.Context(), g[1], w); err != nil {
			return err
		}
		if accion == "start" {
			if err := s.revalidarMontajes(r.Context(), g[1]); err != nil {
				return err
			}
			if err := s.limitarSimulador(r.Context(), g[1]); err != nil {
				return err
			}
		}
		if m == http.MethodDelete {
			return s.borrarSimulador(w, r, g[1])
		}
	case m == http.MethodPost && ruta == "/images/create":
		if err := ValidarImagen(r.URL.Query().Get("fromImage")); err != nil {
			return err
		}
	case m == http.MethodGet && rutaImagen.MatchString(ruta):
		// En un nodo (con catálogo) toda imagen del sensor va por digest; sin catálogo,
		// el banco de pruebas despliega la que acaba de construir, por etiqueta.
		ref, _ := url.PathUnescape(rutaImagen.FindStringSubmatch(ruta)[1])
		if s.Reglas.Catalogo != nil && len(digest(ref)) != len("sha256:")+64 {
			return rechazar("images are only inspected by digest")
		}
	case m == http.MethodPost && ruta == "/networks/create":
		cuerpo, err := leerJSON(r)
		if err != nil {
			return err
		}
		if err := ValidarRed(cuerpo, s.Reglas.RedPropia); err != nil {
			return err
		}
	case rutaRed.MatchString(ruta):
		g := rutaRed.FindStringSubmatch(ruta)
		nombre, _ := url.PathUnescape(g[1])
		switch {
		case m == http.MethodGet && g[3] == "" && redNuestra(nombre):
		case m == http.MethodDelete && g[3] == "" && strings.HasPrefix(nombre, "sugardaddy-trampas"):
		default:
			// connect/disconnect: las trampas se unen a su red al crearse.
			return rechazar("%s on network %q is not allowed", m, nombre)
		}
	case m == http.MethodGet && ruta == "/volumes":
		return s.volumenes(w, r)
	case m == http.MethodDelete && rutaVolumen.MatchString(ruta):
		nombre, _ := url.PathUnescape(rutaVolumen.FindStringSubmatch(ruta)[1])
		if !VolumenNuestro(nombre) {
			return rechazar("volume %q is not a decoy volume", nombre)
		}
	default:
		return rechazar("%s %s is not allowed", m, ruta)
	}
	s.proxy.ServeHTTP(w, r)
	return nil
}

// redNuestra: las redes que el sensor mira (las de las trampas, la del banco y la del
// simulador). Por nombre: un id no empieza así.
func redNuestra(nombre string) bool {
	return strings.HasPrefix(nombre, "sugardaddy-trampas") || strings.HasPrefix(nombre, prefijoRedBanco) || nombre == RedSimulador
}

// info: de GET /info, solo lo que el sensor usa (docker.Info), y de las etiquetas de
// la máquina, las de Docker Desktop (motor.modoDe). Ni el nombre de la máquina, ni
// registros, ni proxies, ni nada más del motor (ZS-14).
func (s *Servidor) info(w http.ResponseWriter, r *http.Request) error {
	var i docker.Info
	if _, err := s.pedir(r.Context(), http.MethodGet, "/info", &i); err != nil {
		return err
	}
	i.Labels = slices.DeleteFunc(i.Labels, func(l string) bool { return !strings.HasPrefix(l, "com.docker.desktop.") })
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(i)
}

// volumenes: de GET /volumes (con los filtros que pida el sensor), solo los de las
// trampas, con su nombre y sus etiquetas (docker.Volumen): ni los ajenos ni dónde
// están ni sus opciones (ZS-14).
func (s *Servidor) volumenes(w http.ResponseWriter, r *http.Request) error {
	var l struct {
		Volumes []docker.Volumen `json:"Volumes"`
	}
	q := url.Values{}
	if f := r.URL.Query().Get("filters"); f != "" {
		q.Set("filters", f)
	}
	if _, err := s.pedir(r.Context(), http.MethodGet, "/volumes?"+q.Encode(), &l); err != nil {
		return err
	}
	l.Volumes = slices.DeleteFunc(l.Volumes, func(v docker.Volumen) bool { return !VolumenNuestro(v.Name) })
	if l.Volumes == nil {
		l.Volumes = []docker.Volumen{}
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(l)
}

// filtraNuestras: el listado tiene que ir filtrado por una etiqueta de Sugardaddy.
func filtraNuestras(filtros string) bool {
	var f map[string][]string
	if json.Unmarshal([]byte(filtros), &f) != nil {
		// Docker también acepta {"label":{"k=v":true}}.
		var g map[string]map[string]bool
		if json.Unmarshal([]byte(filtros), &g) != nil {
			return false
		}
		for k := range g["label"] {
			f = map[string][]string{"label": append(f["label"], k)}
		}
	}
	for _, e := range f["label"] {
		if strings.HasPrefix(e, "sugardaddy.") {
			return true
		}
	}
	return false
}

func (s *Servidor) crear(w http.ResponseWriter, r *http.Request) error {
	cfg, err := leerJSON(r)
	if err != nil {
		return err
	}
	var man *plan.Manifiesto
	if c := r.Header.Get(CabeceraManifiesto); c != "" {
		b, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			return rechazar("the manifest header is not base64")
		}
		var m plan.Manifiesto
		if err := json.Unmarshal(b, &m); err != nil {
			return rechazar("the manifest header is not a manifest")
		}
		man = &m
	}
	p := Peticion{Nombre: r.URL.Query().Get("name"), Config: cfg, Manifiesto: man, Simulacion: r.Header.Get(CabeceraSimulacion)}
	tipo, err := s.Reglas.Validar(p)
	if err != nil {
		return err
	}
	usernsDeSonda(tipo, cfg)
	if tipo == TipoTrampa {
		a, err := s.Aislamiento(r.Context())
		if err != nil {
			return err
		}
		perfil, seccomp := s.perfil(man.ID)
		con := a.EndurecerCon(cfg, man.Red != nil, perfil)
		sinDNS(cfg)
		if con == AislamientoRunsc {
			seccomp = "-"
		}
		slog.Info("sd-motor: decoy created", "trampa", etiquetas(cfg)[EtiquetaTrampa], "aislamiento", con, "seccomp", seccomp)
	}
	if tipo == TipoSimulador {
		// Como una trampa: gVisor si lo hay, el seccomp común y el DNS inerte.
		a, err := s.Aislamiento(r.Context())
		if err != nil {
			return err
		}
		con := a.EndurecerCon(cfg, false, PerfilSeccomp())
		sinDNS(cfg)
		slog.Info("sd-motor: simulator created", "ejercicio", etiquetas(cfg)[EtiquetaEjercicio], "aislamiento", con)
	}
	b, _ := json.Marshal(cfg)
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	r.Header.Set("Content-Length", fmt.Sprint(len(b)))
	s.proxy.ServeHTTP(w, r)
	return nil
}

// DNSInerte es el servidor de nombres que sd-motor pone a toda trampa (ZS-9, V28): una
// dirección de documentación (RFC 5737) que no existe en ninguna red. El DNS de Docker
// (127.0.0.11) sigue resolviendo lo suyo, pero lo de fuera solo lo puede preguntar ahí:
// desde el espacio de red de la trampa, que el cortafuegos de las trampas rechaza
// (cortafuegos.CadenaTrampasSalida), y nunca desde la máquina, como haría con un
// resolvedor local (127.0.0.53, dnsmasq) de su resolv.conf. Una trampa no tiene salida:
// no necesita resolver nombres de fuera.
const DNSInerte = "192.0.2.53"

// sinDNS deja la trampa con DNSInerte como único servidor de nombres. Lo pone sd-motor,
// después de Validar, como el runtime y los perfiles: el sensor no lo pide (Dns no está
// en camposHost) y así no hay que publicar los dos a la vez.
func sinDNS(cfg map[string]any) {
	h := cfg["HostConfig"].(map[string]any)
	h["Dns"] = []string{DNSInerte}
	// «.»: sin dominio de búsqueda, ni el de la máquina (el del dominio de la empresa).
	h["DnsSearch"] = []string{"."}
}

// usernsDeSonda: las sondas con la red de la máquina (puerta-enlace, puertos-anfitrion)
// van en su espacio de usuarios: con userns-remap en el daemon (§4d), Docker no deja la
// red del anfitrión sin él. Sin remap no cambia nada. Las trampas y el acompañante,
// nunca: con remap, su root no es el de la máquina.
func usernsDeSonda(tipo Tipo, cfg map[string]any) {
	if tipo != TipoSonda {
		return
	}
	if h, _ := cfg["HostConfig"].(map[string]any); h != nil && h["NetworkMode"] == "host" {
		h["UsernsMode"] = "host"
	}
}

// perfil: el seccomp de una trampa y cuál es (propio, comun u observar).
func (s *Servidor) perfil(modulo string) (string, string) {
	if s.Observar {
		return PerfilObservacion(s.Vistas), "observar"
	}
	var l []string
	if s.Llamadas != nil {
		l = s.Llamadas(modulo)
	}
	if p, propio := PerfilSeccompPara(l); propio {
		return p, "propio"
	}
	return PerfilSeccomp(), "comun"
}

// leerJSON lee el cuerpo (con tope) y lo deja otra vez para reenviarlo.
func leerJSON(r *http.Request) (map[string]any, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, rechazar("the request body is not JSON")
	}
	if err := sinClavesAmbiguas(m, ""); err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	return m, nil
}

// esNuestro: el contenedor existe y es del sensor. Si no existe, contesta el 404
// de Docker (el sensor lo espera al borrar algo que ya no está).
func (s *Servidor) esNuestro(ctx context.Context, id string, w http.ResponseWriter) error {
	et, existe, err := s.etiquetasDe(ctx, id)
	if err != nil {
		return err
	}
	if !existe {
		escribirError(w, http.StatusNotFound, "No such container: "+id)
		return errRespondido
	}
	if !EtiquetasNuestras(et) {
		return rechazar("container %q is not the sensor's", recortar(id, 40))
	}
	return nil
}

// revalidarMontajes: Docker resuelve el origen de los binds (y la carpeta de los
// volúmenes de disco) al arrancar el contenedor, no al crearlo, y entre una cosa y
// otra el sensor puede cambiar una carpeta suya por un enlace. Al arrancar se miran
// otra vez, con la misma regla que al crear (montable, camino.go).
func (s *Servidor) revalidarMontajes(ctx context.Context, id string) error {
	var c struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		HostConfig struct {
			Mounts []struct {
				Type          string `json:"Type"`
				Source        string `json:"Source"`
				VolumeOptions *struct {
					DriverConfig *struct {
						Options map[string]string `json:"Options"`
					} `json:"DriverConfig"`
				} `json:"VolumeOptions"`
			} `json:"Mounts"`
		} `json:"HostConfig"`
	}
	if _, err := s.pedir(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", &c); err != nil {
		return err
	}
	datos := filepath.Clean(s.Reglas.Datos)
	for _, m := range c.HostConfig.Mounts {
		ruta := ""
		switch {
		case m.Type == "bind":
			ruta = m.Source
		case m.Type == "volume" && m.VolumeOptions != nil && m.VolumeOptions.DriverConfig != nil:
			ruta = m.VolumeOptions.DriverConfig.Options["device"]
		}
		if m.Type == "volume" && m.Source != "" {
			// Lo que monta Docker son las opciones guardadas del volumen, no las del
			// contenedor: un volumen ya creado con otras se reutiliza sin DriverConfig (V30).
			if err := s.volumenGuardado(ctx, m.Source, c.Config.Labels[EtiquetaTrampa], datos); err != nil {
				return err
			}
		}
		if ruta == "" {
			continue
		}
		if err := s.Reglas.montable(ruta); err != nil {
			return err
		}
	}
	return nil
}

// volumenGuardado: un volumen con opciones solo puede ser una carpeta del disco de su trampa
// (type none, o bind, device dentro de discos/<id>), como pide volumen() al crearlo.
func (s *Servidor) volumenGuardado(ctx context.Context, nombre, trampa string, datos string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/volumes/"+url.PathEscape(nombre), nil)
	if err != nil {
		return err
	}
	resp, err := s.cliente.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("docker %d inspecting volume %s", resp.StatusCode, nombre)
	}
	var v struct {
		Driver  string            `json:"Driver"`
		Options map[string]string `json:"Options"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if len(bytes.TrimSpace(b)) > 0 {
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
	}
	if len(v.Options) == 0 {
		return nil
	}
	dev := v.Options["device"]
	if (v.Driver != "" && v.Driver != "local") || len(v.Options) != 3 || v.Options["type"] != "none" || v.Options["o"] != "bind" ||
		trampa == "" || filepath.Clean(dev) != dev || !dentro(dev, discos.Dir(datos, trampa)) {
		return rechazar("volume %q is not a folder of its decoy's disk", recortar(nombre, 80))
	}
	return s.Reglas.montable(dev)
}

// errRespondido: ya se ha contestado; ServeHTTP no añade nada.
var errRespondido = &Rechazo{Codigo: "respondido"}

func (s *Servidor) etiquetasDe(ctx context.Context, id string) (map[string]string, bool, error) {
	var c struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	cod, err := s.pedir(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", &c)
	if cod == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return c.Config.Labels, true, nil
}

func (s *Servidor) trampaDe(contenedor string) (string, bool) {
	et, existe, err := s.etiquetasDe(context.Background(), contenedor)
	if err != nil || !existe || et[EtiquetaTrampa] == "" {
		return "", false
	}
	return et[EtiquetaTrampa], true
}

func (s *Servidor) usuarioImagen(imagen string) (string, error) {
	var i struct {
		Config struct {
			User string `json:"User"`
		} `json:"Config"`
	}
	_, err := s.pedir(context.Background(), http.MethodGet, "/images/"+url.PathEscape(imagen)+"/json", &i)
	return i.Config.User, err
}

func (s *Servidor) volumenesImagen(imagen string) ([]string, error) {
	var i struct {
		Config struct {
			Volumes map[string]any `json:"Volumes"`
		} `json:"Config"`
	}
	_, err := s.pedir(context.Background(), http.MethodGet, "/images/"+url.PathEscape(imagen)+"/json", &i)
	var r []string
	for v := range i.Config.Volumes {
		r = append(r, v)
	}
	return r, err
}

// pedir habla con Docker directamente (sin versión: la ruta sin prefijo vale).
func (s *Servidor) pedir(ctx context.Context, metodo, ruta string, salida any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, metodo, "http://docker"+ruta, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.cliente.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
		return resp.StatusCode, fmt.Errorf("docker %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(salida)
}

// Aislamiento: lo que sd-motor aplica a las trampas, medido con lo que dice el
// motor (se vuelve a mirar cada minuto: el appliance puede ganar runsc al actualizarse).
func (s *Servidor) Aislamiento(ctx context.Context) (Aislamiento, error) {
	s.preparar()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.aislamiento != nil && time.Since(s.cuando) < time.Minute {
		return *s.aislamiento, nil
	}
	var info struct {
		Runtimes        map[string]any `json:"Runtimes"`
		SecurityOptions []string       `json:"SecurityOptions"`
	}
	if _, err := s.pedir(ctx, http.MethodGet, "/info", &info); err != nil {
		return Aislamiento{}, err
	}
	var rts []string
	for k := range info.Runtimes {
		rts = append(rts, k)
	}
	a := Decidir(rts, s.UsarRunsc, TieneSeccomp(info.SecurityOptions), s.AppArmor)
	s.aislamiento, s.cuando = &a, time.Now()
	return a, nil
}

func escribirError(w http.ResponseWriter, codigo int, mensaje string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(codigo)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": mensaje})
}

// Escuchar abre el socket de sd-motor con permisos solo para su grupo (el del
// sensor) y atiende hasta que se cancela el contexto.
func (s *Servidor) Escuchar(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s, MaxHeaderBytes: 4 << 20, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		c, cancelar := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelar()
		_ = srv.Shutdown(c)
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// PuertosTrampas: los puertos TCP publicados en todas las direcciones por las trampas en
// marcha de ese sensor (Reglas.Simulador: los únicos destinos del simulador).
func (s *Servidor) PuertosTrampas(sensor string) (map[int]bool, error) {
	s.preparar()
	filtro, _ := json.Marshal(map[string][]string{"label": {EtiquetaTrampa, EtiquetaSensor + "=" + sensor}, "status": {"running"}})
	var lista []struct {
		Ports []struct {
			IP         string `json:"IP"`
			PublicPort int    `json:"PublicPort"`
			Type       string `json:"Type"`
		} `json:"Ports"`
	}
	if _, err := s.pedir(context.Background(), http.MethodGet, "/containers/json?filters="+url.QueryEscape(string(filtro)), &lista); err != nil {
		return nil, err
	}
	r := map[int]bool{}
	for _, c := range lista {
		for _, p := range c.Ports {
			if p.Type == "tcp" && p.PublicPort > 0 && (p.IP == "" || p.IP == "0.0.0.0" || p.IP == "::") {
				r[p.PublicPort] = true
			}
		}
	}
	return r, nil
}

// UsuarioImagen: el USER de una imagen local.
func (s *Servidor) UsuarioImagen(imagen string) (string, error) {
	s.preparar()
	return s.usuarioImagen(imagen)
}

// SPDX-License-Identifier: AGPL-3.0-only

package intermediario

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kinomakino/sugardaddy/sensor/internal/plan"
)

// dockerFalso: lo que llega a Docker detrás de sd-motor.
type dockerFalso struct {
	mu        sync.Mutex
	recibidas []string
	creada    map[string]any
	// consultaEventos: la consulta de cada GET /events que llegó a Docker.
	consultaEventos []string
}

func (d *dockerFalso) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.recibidas = append(d.recibidas, r.Method+" "+r.URL.Path)
	d.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/events"):
		d.mu.Lock()
		d.consultaEventos = append(d.consultaEventos, r.URL.RawQuery)
		d.mu.Unlock()
		w.WriteHeader(200)
	case strings.HasSuffix(r.URL.Path, "/containers/json"):
		w.WriteHeader(204)
	case strings.HasSuffix(r.URL.Path, "/info"):
		_, _ = io.WriteString(w, `{"Runtimes":{"runc":{}},"SecurityOptions":["name=seccomp,profile=builtin"],"Name":"servidor-de-nominas","RegistryConfig":{"Mirrors":["https://espejo.interno"]},"NCPU":4,"Labels":["com.docker.desktop.address=x","empresa=ACME"]}`)
	case strings.HasSuffix(r.URL.Path, "/volumes"):
		_, _ = io.WriteString(w, `{"Volumes":[{"Name":"sd-local-cache-1-0","Labels":{"sugardaddy.sensor":"local"},"Mountpoint":"/var/lib/docker/volumes/sd-local-cache-1-0/_data"},{"Name":"nominas-db","Labels":{"sd-":"x"},"Options":{"password":"secreta"}}]}`)
	case strings.HasSuffix(r.URL.Path, "/containers/sd-local-cache-1/json"):
		_, _ = io.WriteString(w, `{"Config":{"Labels":{"sugardaddy.trampa":"cache-1","sugardaddy.sensor":"local"}}}`)
	case strings.HasSuffix(r.URL.Path, "/containers/sugardaddy-consola-1/json"):
		_, _ = io.WriteString(w, `{"Config":{"Labels":{"com.docker.compose.service":"consola"}}}`)
	case strings.Contains(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
		w.WriteHeader(404)
		_, _ = io.WriteString(w, `{"message":"No such container"}`)
	case strings.Contains(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
		_, _ = io.WriteString(w, `{"Config":{"User":"65534"}}`)
	case strings.HasSuffix(r.URL.Path, "/containers/create"):
		b, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		_ = json.Unmarshal(b, &d.creada)
		d.mu.Unlock()
		_, _ = io.WriteString(w, `{"Id":"abc"}`)
	default:
		w.WriteHeader(204)
	}
}

func arrancar(t *testing.T, ajustes ...func(*Servidor)) (*http.Client, *dockerFalso) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sdm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	falso := &dockerFalso{}
	lnD, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = http.Serve(lnD, falso) }()
	s := &Servidor{Docker: filepath.Join(dir, "d.sock"), UsarRunsc: true, Reglas: reglasPrueba()}
	s.Reglas.TrampaDe = nil // la de verdad, preguntando a Docker
	for _, a := range ajustes {
		a(s)
	}
	ln, err := escuchar(filepath.Join(dir, "m", "motor.sock"), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancelar := context.WithCancel(context.Background())
	t.Cleanup(cancelar)
	go func() { _ = s.Escuchar(ctx, ln) }()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "m", "motor.sock"))
	}}}
	return c, falso
}

func pedir(t *testing.T, c *http.Client, metodo, ruta, cuerpo string, cab map[string]string) (int, string) {
	t.Helper()
	var r io.Reader
	if cuerpo != "" {
		r = strings.NewReader(cuerpo)
	}
	req, _ := http.NewRequest(metodo, "http://motor"+ruta, r)
	for k, v := range cab {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestServidor(t *testing.T) {
	c, falso := arrancar(t)
	casos := []struct {
		metodo, ruta string
		quiero       int
	}{
		{"GET", "/v1.47/version", 204},
		{"GET", "/v1.47/containers/json?all=1", 403},
		{"GET", `/v1.47/containers/json?filters={"label":["sugardaddy.sensor=local"]}`, 204},
		{"POST", "/v1.47/containers/sd-local-cache-1/start", 204},
		{"POST", "/v1.47/containers/sd-local-cache-1/exec", 403},
		{"PUT", "/v1.47/containers/sd-local-cache-1/archive", 403},
		{"DELETE", "/v1.47/containers/sugardaddy-consola-1", 403},
		{"POST", "/v1.47/containers/sugardaddy-consola-1/stop", 403},
		{"DELETE", "/v1.47/containers/ya-no-esta", 404},
		{"POST", "/v1.47/images/create?fromImage=alpine:latest", 403},
		{"POST", "/v1.47/images/create?fromImage=r/x@sha256:" + strings.Repeat("a", 64), 204},
		{"DELETE", "/v1.47/volumes/sugardaddy_datos-postgres", 403},
		{"DELETE", "/v1.47/volumes/sd-local-cache-1-0", 204},
		{"POST", "/v1.47/networks/sugardaddy_nodo/connect", 403},
		{"POST", "/v1.47/build", 403},
		{"POST", "/v1.47/swarm/init", 403},
		{"GET", "/v1.47/containers/sd-local-cache-1/logs", 204},
	}
	for _, x := range casos {
		if cod, cuerpo := pedir(t, c, x.metodo, x.ruta, "", nil); cod != x.quiero {
			t.Errorf("%s %s: %d (quería %d) %s", x.metodo, x.ruta, cod, x.quiero, cuerpo)
		}
	}
	// Crear una trampa: sin manifiesto, no; con él, llega a Docker con el perfil puesto.
	cfg, _ := json.Marshal(configPrueba())
	if cod, cuerpo := pedir(t, c, "POST", "/v1.47/containers/create?name=sd-local-cache-1", string(cfg), nil); cod != 403 || !strings.Contains(cuerpo, CodigoSinManif) {
		t.Fatalf("sin manifiesto: %d %s", cod, cuerpo)
	}
	man, _ := json.Marshal(manifiestoPrueba())
	cab := map[string]string{CabeceraManifiesto: base64.StdEncoding.EncodeToString(man)}
	if cod, cuerpo := pedir(t, c, "POST", "/v1.47/containers/create?name=sd-local-cache-1", string(cfg), cab); cod != 200 {
		t.Fatalf("con manifiesto: %d %s", cod, cuerpo)
	}
	opts := lista(falso.creada["HostConfig"].(map[string]any)["SecurityOpt"])
	if len(opts) != 2 || !strings.HasPrefix(opts[1], "seccomp=") {
		t.Fatalf("sd-motor tiene que poner su seccomp: %v", opts)
	}
	// ZS-9: un DNS que no existe y sin dominio de búsqueda, lo pida o no el sensor.
	if dns := lista(falso.creada["HostConfig"].(map[string]any)["Dns"]); len(dns) != 1 || dns[0] != DNSInerte {
		t.Fatalf("sd-motor tiene que poner su DNS inerte: %v", dns)
	}
	if b := lista(falso.creada["HostConfig"].(map[string]any)["DnsSearch"]); len(b) != 1 || b[0] != "." {
		t.Fatalf("sin dominio de búsqueda: %v", b)
	}
	// El sensor no puede elegir otro DNS (uno que sí resuelva).
	otroDNS := configPrueba()
	hc(otroDNS)["Dns"] = []string{"10.0.0.53"}
	if b, _ := json.Marshal(otroDNS); true {
		if cod, _ := pedir(t, c, "POST", "/v1.47/containers/create?name=sd-local-cache-1", string(b), cab); cod != 403 {
			t.Fatalf("Dns del sensor: %d", cod)
		}
	}
	// Privileged no llega nunca a Docker.
	priv := configPrueba()
	hc(priv)["Privileged"] = true
	b, _ := json.Marshal(priv)
	if cod, _ := pedir(t, c, "POST", "/v1.47/containers/create?name=x", string(b), cab); cod != 403 {
		t.Fatalf("privileged: %d", cod)
	}
	// Lo que sd-motor dice de su aislamiento.
	if cod, cuerpo := pedir(t, c, "GET", RutaAislamiento, "", nil); cod != 200 || !strings.Contains(cuerpo, AislamientoSeccomp) || !strings.Contains(cuerpo, MotivoSinRunsc) {
		t.Fatalf("aislamiento: %d %s", cod, cuerpo)
	}
	// Sin servicio de discos se rechaza; nunca llega a Docker.
	if cod, _ := pedir(t, c, "POST", RutaDiscos, `{}`, nil); cod != 403 {
		t.Fatalf("discos sin servicio: %d", cod)
	}
	for _, r := range falso.recibidas {
		if strings.Contains(r, "consola") && !strings.HasSuffix(r, "/json") {
			t.Fatalf("una acción sobre un contenedor ajeno llegó a Docker: %s", r)
		}
	}
}

// ZS-14: un sensor tomado no inspecciona la máquina a través de sd-motor.
func TestServidorNoEnseñaLaMaquina(t *testing.T) {
	c, falso := arrancar(t, func(s *Servidor) { s.Reglas.Catalogo = func(plan.Manifiesto) string { return "" } })
	// /info: solo lo que el sensor usa.
	cod, cuerpo := pedir(t, c, "GET", "/v1.47/info", "", nil)
	if cod != 200 || !strings.Contains(cuerpo, `"NCPU":4`) || !strings.Contains(cuerpo, "name=seccomp") || !strings.Contains(cuerpo, "com.docker.desktop.") {
		t.Fatalf("info: %d %s", cod, cuerpo)
	}
	for _, no := range []string{"servidor-de-nominas", "espejo.interno", "ACME", "Runtimes"} {
		if strings.Contains(cuerpo, no) {
			t.Fatalf("info enseña %q: %s", no, cuerpo)
		}
	}
	// /volumes: solo los de las trampas, con su nombre y etiquetas.
	cod, cuerpo = pedir(t, c, "GET", `/v1.47/volumes?filters={"label":["sugardaddy.sensor=local"]}`, "", nil)
	if cod != 200 || !strings.Contains(cuerpo, "sd-local-cache-1-0") || strings.Contains(cuerpo, "nominas") || strings.Contains(cuerpo, "Mountpoint") {
		t.Fatalf("volumes: %d %s", cod, cuerpo)
	}
	// Redes: solo las de Sugardaddy.
	casos := []struct {
		ruta   string
		quiero int
	}{
		{"/v1.47/networks/sugardaddy-trampas-aisladas", 204},
		{"/v1.47/networks/sugardaddy-trampas", 204},
		{"/v1.47/networks/sugardaddy-simulador", 204},
		{"/v1.47/networks/sd-banco-cowrie", 204},
		{"/v1.47/networks/bridge", 403},
		{"/v1.47/networks/sugardaddy_nodo", 403},
		{"/v1.47/networks/0123abcd", 403},
		// Imágenes: solo por digest (con catálogo, en un nodo).
		{"/v1.47/images/r%2Fx@sha256:" + strings.Repeat("a", 64) + "/json", 204},
		{"/v1.47/images/r%2Fx:1@sha256:" + strings.Repeat("a", 64) + "/json", 204},
		{"/v1.47/images/postgres:16/json", 403},
		{"/v1.47/images/0123abcd/json", 403},
	}
	for _, x := range casos {
		cod, cuerpo := pedir(t, c, "GET", x.ruta, "", nil)
		if x.quiero == 204 && cod == 403 || x.quiero == 403 && cod != 403 {
			t.Errorf("GET %s: %d (quería %d) %s", x.ruta, cod, x.quiero, cuerpo)
		}
	}
	for _, r := range falso.recibidas {
		if strings.Contains(r, "bridge") || strings.Contains(r, "postgres") || strings.Contains(r, "0123abcd") || strings.Contains(r, "sugardaddy_nodo") {
			t.Fatalf("llegó a Docker: %s", r)
		}
	}
}

// Sin catálogo (banco de pruebas, imagen construida en local) una imagen por etiqueta sí.
func TestServidorImagenLocalEnElBanco(t *testing.T) {
	c, _ := arrancar(t)
	if cod, cuerpo := pedir(t, c, "GET", "/v1.47/images/sd-prueba%2Fcowrie:local/json", "", nil); cod == 403 {
		t.Fatalf("%d %s", cod, cuerpo)
	}
}

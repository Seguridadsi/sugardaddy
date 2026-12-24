// SPDX-License-Identifier: AGPL-3.0-only

package docker

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kinomakino/sugardaddy/sensor/internal/docker/motorfalso"
)

// tarCon arma un tar con un único fichero regular, como el que devuelve la API
// de archivo de Docker para un path que es un fichero.
func tarCon(t *testing.T, nombre string, datos []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: nombre, Mode: 0o600, Size: int64(len(datos)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(datos); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPrimerFicheroTar(t *testing.T) {
	datos := []byte("\x7fELF binario de mentira")
	b, err := primerFicheroTar(bytes.NewReader(tarCon(t, "deadbeef", datos)), 1<<20)
	if err != nil || !bytes.Equal(b, datos) {
		t.Fatalf("no extrajo el fichero: %q %v", b, err)
	}
	// Pasa del tope: error, no se trae.
	if _, err := primerFicheroTar(bytes.NewReader(tarCon(t, "x", datos)), 4); err == nil {
		t.Fatal("tenía que rechazar por el tope")
	}
	// Tar sin ningún fichero regular (solo un directorio): error.
	var soloDir bytes.Buffer
	tw := tar.NewWriter(&soloDir)
	_ = tw.WriteHeader(&tar.Header{Name: "dir/", Typeflag: tar.TypeDir})
	_ = tw.Close()
	if _, err := primerFicheroTar(bytes.NewReader(soloDir.Bytes()), 1<<20); err == nil {
		t.Fatal("un tar sin fichero regular es error")
	}
}

// LeerDeContenedor saca el fichero del contenedor por la API de archivo de
// Docker, pidiendo el path que le dan; un 404 es NoExiste.
func TestLeerDeContenedor(t *testing.T) {
	datos := []byte("\x7fELF binario de mentira")
	var pedido string
	h := motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/containers/sd-s1-t1/archive") {
			pedido = r.URL.Path + "?" + r.URL.RawQuery
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarCon(t, "deadbeef", datos))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"no existe"}`))
	}))
	d := Nuevo(servir(t, h))
	b, err := d.LeerDeContenedor(context.Background(), "sd-s1-t1", "/tmp/deadbeef", 1<<20)
	if err != nil || !bytes.Equal(b, datos) {
		t.Fatalf("%q %v", b, err)
	}
	if !strings.Contains(pedido, "/containers/sd-s1-t1/archive?path=%2Ftmp%2Fdeadbeef") {
		t.Fatalf("no pidió el path esperado: %q", pedido)
	}
	// Un contenedor o path que no está: 404 → NoExiste, para que el que llama lo distinga.
	if _, err := d.LeerDeContenedor(context.Background(), "noesta", "/x", 1<<20); !NoExiste(err) {
		t.Fatalf("un 404 tenía que ser NoExiste: %v", err)
	}
}

// servir levanta un motor falso por un socket unix y devuelve su ruta.
func servir(t *testing.T, h http.Handler) string {
	t.Helper()
	// Ruta corta: macOS no admite rutas de socket de más de 104 caracteres.
	base, err := os.MkdirTemp("", "dk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	sock := filepath.Join(base, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// lista contesta a GET /containers/json; lo demás, 404.
var lista = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/containers/json" {
		_, _ = w.Write([]byte(`[{"Id":"c1","Names":["/sd-s1-t1"],"State":"running","Labels":{"sugardaddy.sensor":"s1"}}]`))
		return
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`{"message":"no existe"}`))
})

// La matriz: con cada motor se habla la versión que toca y lo que se pide
// llega (el motor falso rechaza, como el de verdad, una versión que no admite).
func TestNegociaConCadaMotor(t *testing.T) {
	for _, c := range []struct {
		nombre      string
		motor       motorfalso.Motor
		api         string
		sinGarantia bool
	}{
		{"Docker 20.10.5 de Debian 11", motorfalso.Docker20_10_5, "1.41", false},
		{"Docker 20.10.7 de Ubuntu 20.04 (clone3 parcheado sin cambiar el número)", motorfalso.Docker20_10_7Ubuntu, "1.41", false},
		{"Docker 20.10.10", motorfalso.Docker20_10_10, "1.41", false},
		{"Docker 24", motorfalso.Docker24, "1.43", false},
		{"Docker 27", motorfalso.Docker27, "1.47", false},
		{"Docker 29.0 (mínima 1.44)", motorfalso.Docker29_0, "1.52", false},
		{"Docker 29.3 (más nueva que la que conocemos)", motorfalso.Docker29_3, APIMaxima, false},
		{"Docker futuro que sube la mínima", motorfalso.DockerFuturo, "1.55", true},
		{"Podman 4", motorfalso.Podman4, "1.41", false},
	} {
		t.Run(c.nombre, func(t *testing.T) {
			d := Nuevo(servir(t, motorfalso.Envolver(c.motor, lista)))
			n, err := d.Negociar(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if n.API != c.api || n.SinGarantia != c.sinGarantia || n.Motor.Version != c.motor.Version {
				t.Fatalf("negociado %+v; se esperaba API %s, sin garantía %v", n, c.api, c.sinGarantia)
			}
			l, err := d.ListarConEtiqueta(context.Background(), "sugardaddy.sensor=s1")
			if err != nil || len(l) != 1 {
				t.Fatalf("la lista no llega: %v %v", l, err)
			}
		})
	}
}

func TestRechazaUnMotorPorDebajoDelMinimo(t *testing.T) {
	for _, c := range []struct {
		nombre string
		motor  motorfalso.Motor
		dice   string
	}{
		{"Docker 19.03", motorfalso.Docker19, "Docker 19.03.15, API 1.40"},
		{"Podman 3", motorfalso.Podman3, "Podman 3.4.4"},
	} {
		t.Run(c.nombre, func(t *testing.T) {
			d := Nuevo(servir(t, motorfalso.Envolver(c.motor, lista)))
			_, err := d.ListarConEtiqueta(context.Background(), "sugardaddy.sensor=s1")
			var em *ErrMotor
			if !errors.As(err, &em) || em.Codigo != MotorAntiguo {
				t.Fatalf("tenía que ser %s: %v", MotorAntiguo, err)
			}
			if !strings.Contains(em.Texto, c.dice) || !strings.Contains(em.Texto, "Docker 20.10 or later") {
				t.Fatalf("el mensaje no dice qué motor hay ni qué hace falta: %q", em.Texto)
			}
		})
	}
}

// Un motor que se actualiza mientras el sensor sigue en marcha (live-restore)
// y deja de admitir la versión negociada: se vuelve a negociar sin fallar.
func TestVuelveANegociarSiElMotorCambia(t *testing.T) {
	var mu sync.Mutex
	motor := motorfalso.Docker24
	sock := servir(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		m := motor
		mu.Unlock()
		motorfalso.Envolver(m, lista).ServeHTTP(w, r)
	}))
	d := Nuevo(sock)
	if n, err := d.Negociar(context.Background()); err != nil || n.API != "1.43" {
		t.Fatalf("%+v %v", n, err)
	}
	mu.Lock()
	motor = motorfalso.Docker29_0
	mu.Unlock()
	if _, err := d.ListarConEtiqueta(context.Background(), "sugardaddy.sensor=s1"); err != nil {
		t.Fatal(err)
	}
	if n, _ := d.Negociar(context.Background()); n.API != "1.52" {
		t.Fatalf("no ha vuelto a negociar: %+v", n)
	}
}

func TestClasificaLosFallosGenerales(t *testing.T) {
	ctx := context.Background()
	codigo := func(err error) string {
		var em *ErrMotor
		if !errors.As(err, &em) {
			return "sin clasificar: " + err.Error()
		}
		if em.Texto == "" {
			return "sin texto"
		}
		return em.Codigo
	}
	t.Run("sin socket", func(t *testing.T) {
		base, err := os.MkdirTemp("", "dk")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(base)
		d := Nuevo(filepath.Join(base, "no-esta.sock"))
		_, err = d.ListarConEtiqueta(ctx, "x")
		if c := codigo(d.Clasificar(err)); c != MotorInalcanzable {
			t.Fatal(c)
		}
	})
	t.Run("sin permiso en el socket", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root se salta los permisos del socket")
		}
		sock := servir(t, motorfalso.Envolver(motorfalso.Docker27, lista))
		if err := os.Chmod(sock, 0); err != nil {
			t.Fatal(err)
		}
		d := Nuevo(sock)
		_, err := d.ListarConEtiqueta(ctx, "x")
		if c := codigo(d.Clasificar(err)); c != MotorPermiso {
			t.Fatal(c)
		}
	})
	t.Run("autorización del motor", func(t *testing.T) {
		d := Nuevo(servir(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"authorization denied by plugin opa"}`))
		}))))
		_, err := d.ListarConEtiqueta(ctx, "x")
		if c := codigo(d.Clasificar(err)); c != MotorPermiso {
			t.Fatal(c)
		}
	})
	t.Run("error de la API", func(t *testing.T) {
		d := Nuevo(servir(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"containerd: connection refused"}`))
		}))))
		_, err := d.ListarConEtiqueta(ctx, "x")
		if c := codigo(d.Clasificar(err)); c != MotorAPI {
			t.Fatal(c)
		}
	})
	t.Run("no es un motor", func(t *testing.T) {
		d := Nuevo(servir(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<html>hola</html>`))
		})))
		_, err := d.ListarConEtiqueta(ctx, "x")
		if c := codigo(d.Clasificar(err)); c != MotorAPI {
			t.Fatal(c)
		}
	})
	t.Run("motor sin versión", func(t *testing.T) {
		d := Nuevo(servir(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{}`))
		})))
		_, err := d.ListarConEtiqueta(ctx, "x")
		if c := codigo(d.Clasificar(err)); c != MotorAPI {
			t.Fatal(c)
		}
	})
}

func TestCompararVersiones(t *testing.T) {
	for _, c := range []struct {
		a, b string
		r    int
	}{
		{"1.9", "1.41", -1},
		{"1.41", "1.41", 0},
		{"1.52", "1.44", 1},
		{"20.10.10", "20.10.9", 1},
		{"20.10.5+dfsg1", "20.10.10", -1},
		{"20.10.25-0ubuntu1~20.04.1", "20.10.10", 1},
		{"v29.0.4", "29.0.4", 0},
		{"dev", "20.10.10", -1},
	} {
		if r := CompararVersiones(c.a, c.b); r != c.r {
			t.Errorf("%s frente a %s: %d, se esperaba %d", c.a, c.b, r, c.r)
		}
	}
}

func TestPasarelasDeUnaRed(t *testing.T) {
	var r Red
	r.IPAM.Config = []struct {
		Subnet  string `json:"Subnet"`
		Gateway string `json:"Gateway"`
	}{
		{Subnet: "172.19.0.0/16", Gateway: "172.19.0.1"},
		// Sin pasarela dicha (algunos Podman): la primera de la subred.
		{Subnet: "fd00:dead:beef::/64"},
		{Subnet: "10.89.3.0/24", Gateway: "::ffff:10.89.3.1"},
	}
	p := r.Pasarelas()
	if strings.Join(p, " ") != "172.19.0.1 fd00:dead:beef::1 10.89.3.1" {
		t.Fatalf("pasarelas: %v", p)
	}
}

// Una sonda corre tan endurecida como una trampa, con el perfil seccomp del
// motor (sin tocarlo), dice cómo ha salido y lo que ha escrito, y no deja
// nada: ni ella ni la que quedara de otra vez.
func TestEjecutarSonda(t *testing.T) {
	sondas := &motorfalso.Sondas{Salida: func(orden []string) (int, string) {
		return 3, "clone3: operation not permitted\n"
	}}
	// La de otra vuelta, cortada a medias, sigue ahí con el mismo nombre.
	sondas.Atender(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/containers/create?name=sd_sonda_s1_prueba", strings.NewReader(`{}`)))
	d := Nuevo(servir(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !sondas.Atender(w, r) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"no existe"}`))
		}
	}))))
	codigo, salida, err := d.EjecutarSonda(context.Background(), Sonda{
		Nombre: "sd_sonda_s1_prueba", Imagen: "r/sensor@sha256:1", Orden: []string{"probar-clone3"}, Red: "none",
		Etiquetas: map[string]string{"sugardaddy.sonda": "s1"},
	})
	if err != nil || codigo != 3 || salida != "clone3: operation not permitted\n" {
		t.Fatalf("código %d, salida %q, error %v", codigo, salida, err)
	}
	if len(sondas.Creadas) != 2 || len(sondas.Borradas) != 2 {
		t.Fatalf("creadas %d y borradas %v: tenía que borrar la vieja y la suya", len(sondas.Creadas), sondas.Borradas)
	}
	hc, _ := sondas.Creadas[1]["HostConfig"].(map[string]any)
	if hc["NetworkMode"] != "none" || hc["ReadonlyRootfs"] != true || fmt.Sprint(hc["CapDrop"]) != "[ALL]" ||
		fmt.Sprint(hc["SecurityOpt"]) != "[no-new-privileges]" || hc["PidsLimit"] == nil || hc["Memory"] == nil {
		t.Fatalf("la sonda no va endurecida como una trampa: %v", hc)
	}
	if sondas.Creadas[1]["Image"] != "r/sensor@sha256:1" || fmt.Sprint(sondas.Creadas[1]["Cmd"]) != "[probar-clone3]" {
		t.Fatalf("sonda: %v", sondas.Creadas[1])
	}
}

// Al borrar una trampa se van también los volúmenes anónimos que declara su
// imagen: si no, cada vez que se rehace quedan en la máquina del cliente.
func TestBorrarQuitaLosVolumenesAnonimos(t *testing.T) {
	var pedido string
	h := motorfalso.Envolver(motorfalso.Docker29_3, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			pedido = r.URL.Path + "?" + r.URL.RawQuery
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	c := Nuevo(servir(t, h))
	if err := c.Borrar(context.Background(), "c1"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(pedido, "/containers/c1?force=1&v=1") {
		t.Fatalf("borrado pedido: %q", pedido)
	}
}

// SEN-5: la red de trampas lleva el puente con nombre fijo. Una de antes, vacía, se
// rehace; con trampas dentro se sigue usando (la rehace el auxiliar de la versión).
func TestRedDeTrampasConNombreDePuente(t *testing.T) {
	for _, enUso := range []bool{false, true} {
		var creada map[string]any
		borrada := false
		vieja := `{"Driver":"bridge","Options":{"com.docker.network.bridge.enable_icc":"false","com.docker.network.bridge.enable_ip_masquerade":"false"},"Containers":{}}`
		if enUso {
			vieja = strings.Replace(vieja, `"Containers":{}`, `"Containers":{"c1":{}}`, 1)
		}
		sock := servir(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/networks/create"):
				_ = json.NewDecoder(r.Body).Decode(&creada)
				_, _ = w.Write([]byte(`{}`))
			case r.Method == http.MethodDelete:
				borrada = true
				w.WriteHeader(http.StatusNoContent)
			case creada != nil:
				b, _ := json.Marshal(map[string]any{"Driver": "bridge", "Options": creada["Options"]})
				_, _ = w.Write(b)
			default:
				_, _ = w.Write([]byte(vieja))
			}
		})))
		g, err := Nuevo(sock).AsegurarRed(context.Background(), "sugardaddy-trampas-aisladas", "sd-trampas0", false)
		if err != nil {
			t.Fatalf("enUso=%v: %v", enUso, err)
		}
		if enUso {
			if borrada || creada != nil || !g {
				t.Fatalf("in use: kept as it is (borrada=%v creada=%v)", borrada, creada)
			}
			continue
		}
		if !borrada || creada["Options"].(map[string]any)[OpcionNombrePuente] != "sd-trampas0" || !g {
			t.Fatalf("empty: recreated with the bridge name: %v", creada)
		}
	}
}

func TestConUsernsAnfitrion(t *testing.T) {
	c := (&Cliente{}).ConUsernsAnfitrion()
	cfg := map[string]any{"Image": "x"}
	c.usernsDelAnfitrion(cfg)
	if cfg["HostConfig"].(map[string]any)["UsernsMode"] != "host" {
		t.Fatal("tendría que ir con UsernsMode=host")
	}
	// Lo que diga la creación manda.
	cfg = map[string]any{"HostConfig": map[string]any{"UsernsMode": ""}}
	c.usernsDelAnfitrion(cfg)
	if cfg["HostConfig"].(map[string]any)["UsernsMode"] != "" {
		t.Fatal("no se cambia lo que ya dice")
	}
	sin := &Cliente{}
	cfg = map[string]any{}
	sin.usernsDelAnfitrion(cfg)
	if _, ok := cfg["HostConfig"]; ok {
		t.Fatal("sin pedirlo, nada")
	}
}

// Un motor roto o sustituido que contesta con un JSON desmedido no llena la memoria del actualizador.
func TestRespuestaDesmedidaDelMotorSeRechaza(t *testing.T) {
	sock := servir(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"c1","Names":["/sd-s1-t1"],"State":"running","Labels":{"x":"`))
		pad := strings.Repeat("a", 1<<20)
		for i := 0; i < TopeRespuestaJSON>>20+2; i++ {
			_, _ = w.Write([]byte(pad))
		}
		_, _ = w.Write([]byte(`"}}]`))
	}))
	c := Nuevo(sock)
	if l, err := c.ListarConEtiqueta(context.Background(), "sugardaddy.sensor"); err == nil {
		t.Fatalf("accepted an oversized response: %d containers", len(l))
	}
}

// El flujo de eventos se lee por líneas con tope: una línea enorme corta la lectura con error (el
// sensor reabre) en vez de llenar la memoria, y las buenas de antes ya se entregaron.
func TestEventosOOMTopeDeLinea(t *testing.T) {
	bueno := `{"Type":"container","Action":"oom","Actor":{"ID":"abc","Attributes":{"sugardaddy.trampa":"t1"}},"time":1700000000}` + "\n"
	ajeno := `{"Type":"container","Action":"die","Actor":{"ID":"x","Attributes":{"sugardaddy.trampa":"t2"}},"time":1700000001}` + "\n"
	d := Nuevo(servir(t, motorfalso.Envolver(motorfalso.Docker27, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/events") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(bueno + ajeno + `{"Action":"oom","pad":"` + strings.Repeat("a", 2*topeLineaEvento) + `"}` + "\n" + bueno))
	}))))
	var vistos []EventoOOM
	err := d.EventosOOM(context.Background(), time.Time{}, func(e EventoOOM) { vistos = append(vistos, e) })
	if err == nil {
		t.Fatal("una línea de 512 KiB debía cortar la lectura con error")
	}
	if len(vistos) != 1 || vistos[0].Trampa != "t1" || vistos[0].Contenedor != "abc" {
		t.Fatalf("eventos entregados antes del corte: %+v", vistos)
	}
}
